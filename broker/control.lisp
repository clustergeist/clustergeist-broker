(in-package #:clustergeist-broker)

(defun control-call (message)
  (let ((uid (sb-posix:passwd-uid (sb-posix:getpwnam "clustergeist-broker"))))
    (call-socket "/run/clustergeist-broker/control.sock" message nil
                 :verify-peer (lambda (peer)
                                (unless (and (plusp uid) (= uid (broker-peer-uid peer)))
                                  (fail "wrong-service"))))))

(defun prepare-unlock (registry name)
  ;; A ticket issued before the terminal prompt lets lock cancel even a prompt
  ;; in a different process. A new daemon never accepts pre-restart tickets.
  (let ((ticket (format nil "~X-~D" (registry-epoch registry) (incf (registry-serial registry)))))
    (drop-session registry name)
    (setf (gethash name (registry-pending registry))
          (make-pending :ticket ticket :deadline (+ (broker-boot-seconds) 180)))
    (obj "ticket" ticket)))

(defun check-record (record)
  (let ((expected (profile-metadata (getv record "name") (getv record "service")
                                    (getv record "origin") (getv record "account") (getv record "ca"))))
    (check-fields record (bind-secret expected (getv record "secret")))))

(defun check-pending (registry name job)
  (unless (and (eq job (gethash name (registry-pending registry)))
               (< (broker-boot-seconds) (pending-deadline job)))
    (fail "cancelled")))

(defun finish-unlock (registry message)
  (let* ((record (getv message "record")) (name (check-name (getv record "name")))
         (seconds (getv message "seconds")) (pending (registry-pending registry))
         (job (with-registry (registry)
                (sweep registry)
                (let ((item (gethash name pending)))
                  (unless (and item (pending-ticket item)
                               (equal (getv message "ticket") (pending-ticket item)))
                    (fail "cancelled"))
                  (setf (pending-ticket item) nil)
                  item))))
    (unwind-protect
         (progn
           (unless (or (eq seconds :null) (typep seconds '(integer 1 9223372036854775807)))
             (fail "invalid-duration"))
           (check-record record)
           (let ((*check-transfer* (lambda () (with-registry (registry) (check-pending registry name job)))))
             (funcall *check-transfer*)
             (multiple-value-bind (headers expiry) (funcall (registry-login registry) record)
               (with-registry (registry)
                 (check-pending registry name job)
                 (setf (gethash name (registry-sessions registry))
                       (make-session :record record :headers headers :expiry expiry
                                     :deadline (when (integerp seconds)
                                                 (+ seconds (broker-boot-seconds)))))
                 (obj)))))
      (with-registry (registry)
        (when (eq job (gethash name pending)) (remhash name pending))))))

(defun lock-profiles (registry name)
  (if name
      (progn (drop-session registry name) (remhash name (registry-pending registry)))
      (progn
        (maphash (lambda (key session) (declare (ignore session)) (drop-session registry key))
                 (registry-sessions registry))
        (clrhash (registry-pending registry))))
  (obj))

(defun control-command (registry message)
  (let ((command (getv message "command")) (name (getv message "name")))
    (unless (= (hash-table-count message)
               (cond ((equal command "unlock") 4)
                     ((equal command "status") 1)
                     ((and (equal command "lock") (not name)) 1)
                     (t 2)))
      (fail "invalid-command"))
    (when (equal command "unlock") (return-from control-command (finish-unlock registry message)))
    (with-registry (registry)
      (sweep registry)
      (cond ((equal command "prepare") (prepare-unlock registry (check-name name)))
            ((equal command "lock") (lock-profiles registry (and name (check-name name))))
            ((equal command "status")
             (obj "profiles"
                  (coerce
                   (loop for key being the hash-keys of (registry-sessions registry) using (hash-value session)
                         collect (obj "name" key "service" (getv (session-record session) "service")
                                      "seconds" (or (remaining session) :null)))
                   'vector)))
            (t (fail "invalid-command"))))))
