(in-package #:clustergeist-broker)

(defvar *audit-profile* nil)
(defvar *audit-profiles* nil)

(defun forward-request (registry message body)
  (let* ((name (check-name (getv message "profile")))
         (session (with-registry (registry) (active-session registry name)))
         (definition (session-definition session))
         (record (session-record session)) (origin (getv record "origin"))
         (method (getv message "method")) (target (getv message "target"))
         (headers (parse-headers (getv message "headers"))))
    (setf *audit-profile* name)
    (unless (and (member (hash-table-count message) '(4 5))
                 (every (lambda (key) (nth-value 1 (gethash key message)))
                        '("profile" "method" "target" "headers"))
                 (or (= (hash-table-count message) 4)
                     (nth-value 1 (gethash "bodySecrets" message))))
      (fail "invalid-request"))
    (check-request method target headers body (definition-header-keys definition))
    (call-with-capacity
     registry origin
     (lambda ()
       (let ((*check-transfer* (lambda () (with-registry (registry) (active-session registry name session)))))
         (when (getv record "ca") (check-record record))
          (multiple-value-bind (references present) (gethash "bodySecrets" message)
            (when present
              (check-injection-headers headers definition)
              (setf body (inject-body-secrets body references (getv record "bodySecrets")))))
          (multiple-value-bind (auth bare-token) (session-headers-for-call registry name session)
            (funcall *check-transfer*)
            (multiple-value-bind (status fields bytes)
                (funcall (registry-exchange registry) origin (getv record "ca")
                         method target headers body auth)
              ;; A late 401 for an older token must not invalidate a newer token.
              (when (and (= status 401) (renewable-p session))
                (with-registry (registry)
                  (active-session registry name session)
                  (when (eq auth (session-headers session)) (setf (session-headers session) nil))))
              (let ((comparison-values (list (getv record "secret") bare-token)))
                (when (getv record "bodySecrets")
                  (maphash (lambda (key value) (declare (ignore key)) (push value comparison-values))
                           (getv record "bodySecrets")))
                (multiple-value-bind (safe-fields safe-bytes filtered)
                    (filter-response definition fields bytes comparison-values)
                  (let ((reply
                          (handler-case
                              (let ((reply (obj "status" status "headers" (wire-headers safe-fields)
                                                "filtered" (if filtered t :false))))
                                ;; Validate the full reply before returning it to the socket writer.
                                (when (or (> (length safe-bytes) +wire-body-limit+)
                                          (> (length (utf8 (encode-json reply))) +wire-metadata-limit+))
                                  (fail "filter_failed"))
                                reply)
                            (error () (fail "filter_failed")))))
                    (with-registry (registry) (active-session registry name session))
                    (values reply safe-bytes)))))))))))

(defun public-error (error)
  ;; Never serialize a Lisp condition, upstream diagnostic or user-supplied text.
  (let ((code (and (typep error 'broker-error) (broker-error-code error))))
    (if (and code (<= 1 (length code) 80)
             (every (lambda (c) (find c "abcdefghijklmnopqrstuvwxyz0123456789_-")) code))
        code "unavailable")))

(defun handle-frame (registry stream control)
  (multiple-value-bind (message body) (sb-sys:with-deadline (:seconds 5) (read-frame stream))
    (if control
        (progn
          (unless (zerop (length body)) (fail "invalid-command"))
          (setf *audit-profile* (let ((name (or (getv message "name") (getv message "record" "name"))))
                                  (when name (check-name name))))
          (let ((reply (control-command registry message)))
            (when (equal (getv message "command") "prepare-all")
              (setf *audit-profiles* (coerce (getv message "names") 'list)))
            (values reply nil (getv message "command"))))
        (forward-request registry message body))))

(defun serve-peer (registry socket expected-uid control id)
  (let ((start (broker-boot-seconds)) (*audit-profile* nil) (*audit-profiles* nil)
        (uid (broker-peer-uid socket)) (event (if control "control" "request")) (outcome "denied"))
    (unwind-protect
         (when (= uid expected-uid)
           (setf (sb-bsd-sockets:non-blocking-mode socket) t)
           (let ((stream (sb-bsd-sockets:socket-make-stream
                          socket :input t :output t :element-type '(unsigned-byte 8))))
             (multiple-value-bind (reply body action)
                 (handler-case (handle-frame registry stream control)
                   (sb-sys:deadline-timeout () (obj "error" "socket-timeout"))
                   (error (e) (obj "error" (public-error e))))
               (when action (setf event action))
               (setf outcome (or (getv reply "error") (getv reply "status") "ok"))
               (sb-sys:with-deadline (:seconds 5) (write-frame stream reply body)))))
      (dolist (profile (or *audit-profiles* (list (or *audit-profile* "-"))))
        (format *error-output* "~&id=~D uid=~D event=~A profile=~A result=~A ms=~D~%"
                id uid event profile outcome
                (round (* 1000 (- (broker-boot-seconds) start))))))))
