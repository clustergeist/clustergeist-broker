(in-package #:clustergeist-broker)

;;; See PROTOCOL.md. Both sockets use this envelope. Never decode the body.
(defconstant +wire-version+ 1)
(defconstant +wire-metadata-limit+ 65536)
(defconstant +wire-body-limit+ (* 16 1024 1024))

(defun check-frame-lengths (metadata body)
  (when (zerop metadata) (fail "invalid-frame"))
  (when (or (> metadata +wire-metadata-limit+) (> body +wire-body-limit+))
    (fail "frame-too-large")))

(defun write-wire-u32 (stream n)
  (loop for shift downfrom 24 to 0 by 8
        do (write-byte (ldb (byte 8 shift) n) stream)))

(defun read-wire-u32 (stream)
  (loop with n = 0 repeat 4
        do (setf n (logior (ash n 8) (read-byte stream)))
        finally (return n)))

(defun write-frame (stream object body)
  (unless (and (hash-table-p object)
               (typep body '(or null (vector (unsigned-byte 8)))))
    (fail "invalid-frame"))
  (let ((metadata (utf8 (encode-json object))))
    (check-frame-lengths (length metadata) (length body))
    (write-sequence #(67 71 66) stream)
    (write-byte +wire-version+ stream)
    (write-wire-u32 stream (length metadata))
    (write-wire-u32 stream (length body))
    (write-sequence metadata stream)
    (when body (write-sequence body stream))
    (finish-output stream)))

(defun read-wire-bytes (stream size)
  (let ((buffer (make-array size :element-type '(unsigned-byte 8))))
    (unless (= size (read-sequence buffer stream)) (fail "truncated-frame"))
    buffer))

(defun read-frame (stream)
  (handler-case
      (progn
        (unless (equalp #(67 71 66) (read-wire-bytes stream 3))
          (fail "invalid-frame"))
        (unless (= (read-byte stream) +wire-version+)
          (fail "unsupported-version"))
        (let ((size (read-wire-u32 stream)) (body-size (read-wire-u32 stream)))
          (check-frame-lengths size body-size)
          (let* ((metadata (read-wire-bytes stream size))
                 (object (handler-case
                             (decode-json (text metadata) :reject-duplicates t)
                           (error () (fail "invalid-frame")))))
            (unless (hash-table-p object) (fail "invalid-frame"))
            (values object (read-wire-bytes stream body-size)))))
    (end-of-file () (fail "truncated-frame"))))

(defun wire-headers (alist)
  (map 'vector (lambda (entry)
                 (unless (typep entry '(cons string string)) (fail "invalid-headers"))
                 (vector (car entry) (cdr entry)))
       alist))

(defun parse-headers (headers)
  (unless (and (vectorp headers) (not (stringp headers))) (fail "invalid-headers"))
  (loop for entry across headers
        do (unless (and (vectorp entry) (= (length entry) 2) (every #'stringp entry))
             (fail "invalid-headers"))
        collect (cons (aref entry 0) (aref entry 1))))

(defun read-wire-reply (stream)
  (multiple-value-bind (reply body) (read-frame stream)
    (multiple-value-bind (code present) (gethash "error" reply)
      (when present
        (unless (and (stringp code) (<= 1 (length code) 80)
                     (every (lambda (c) (find c "abcdefghijklmnopqrstuvwxyz0123456789-_")) code))
          (fail "invalid-reply"))
        (fail code)))
    (values reply body)))

(defun call-socket (path object body &key verify-peer)
  "Exchange one frame. VERIFY-PEER must signal on mismatch, before any write."
  (handler-case
      (let ((socket (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
        (unwind-protect
             (sb-sys:with-deadline (:seconds 120)
               ;; Avoid waiting indefinitely on a full Unix listen queue.
               (setf (sb-bsd-sockets:non-blocking-mode socket) t)
               (sb-bsd-sockets:socket-connect socket (namestring path))
               (when verify-peer (funcall verify-peer socket))
               (let ((stream (sb-bsd-sockets:socket-make-stream
                              socket :input t :output t :element-type '(unsigned-byte 8))))
                 (write-frame stream object body)
                 (read-wire-reply stream)))
          (sb-bsd-sockets:socket-close socket :abort t)))
    (sb-sys:deadline-timeout () (fail "socket-timeout"))
    (sb-bsd-sockets:socket-error () (fail "socket-error"))
    (stream-error () (fail "socket-error"))))

(defun request (socket-path profile method target &key headers body verify-peer
                                                   (body-secrets nil body-secrets-p))
  "Send one API request without retries. BODY-SECRETS is an alist of pointers and names.
Return status, header alist, octets and filtered-p."
  (unless (and (stringp profile) (stringp method) (stringp target))
    (fail "invalid-request"))
  (let ((metadata (obj "profile" profile "method" method "target" target
                       "headers" (wire-headers headers))))
    (when body-secrets-p
      (unless (and (consp body-secrets) (listp body-secrets)
                   (every (lambda (pair) (and (consp pair) (stringp (car pair))
                                              (stringp (cdr pair))))
                          body-secrets))
        (fail "invalid-request"))
      (setf (gethash "bodySecrets" metadata)
            (map 'vector (lambda (pair) (obj "pointer" (car pair) "secret" (cdr pair)))
                 body-secrets)))
    (multiple-value-bind (reply bytes)
        (call-socket socket-path metadata body :verify-peer verify-peer)
      (let ((status (getv reply "status")) (filtered (getv reply "filtered")))
        (unless (and (typep status '(integer 100 599)) (member filtered '(t :false)))
          (fail "invalid-reply"))
        (values status (parse-headers (getv reply "headers")) bytes (eq filtered t))))))
