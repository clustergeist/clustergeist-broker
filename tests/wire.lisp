(in-package #:clustergeist-broker)

(defun test-wire-input (path)
  (flet ((reject (code prefix &optional text)
           (with-open-file (out path :direction :output :element-type '(unsigned-byte 8)
                                     :if-exists :supersede)
             (write-sequence prefix out)
             (when text (write-sequence (utf8 text) out)))
           (with-open-file (in path :element-type '(unsigned-byte 8))
             (handler-case (progn (read-frame in) (error "Accepted bad frame"))
               (broker-error (e) (assert (equal code (broker-error-code e))))))))
    (reject "unsupported-version" #(67 71 66 2))
    (reject "truncated-frame" #(67 71 66 1 0))
    (reject "frame-too-large" #(67 71 66 1 0 1 0 1 0 0 0 0))
    (reject "frame-too-large" #(67 71 66 1 0 0 0 2 1 0 0 1))
    (reject "invalid-frame" #(67 71 66 1 0 0 0 2 0 0 0 0) "[]")
    (reject "invalid-frame" #(67 71 66 1 0 0 0 13 0 0 0 0) "{\"a\":1,\"a\":2}")
    (reject "truncated-frame" #(67 71 66 1 0 0 0 2 0 0 0 1) "{}")))

(defun test-wire-client (path)
  (let ((listener (make-instance 'sb-bsd-sockets:local-socket :type :stream))
        (target "/x%2Fy?q=1&q=2")
        (headers '(("X-Trace" . "one") ("X-Trace" . "two") ("If-Match" . "\"a\"")))
        (body (make-array 1048576 :element-type '(unsigned-byte 8))))
    (dotimes (i (length body)) (setf (aref body i) (mod i 256)))
    (unwind-protect
         (progn
           (sb-bsd-sockets:socket-bind listener path)
           (sb-bsd-sockets:socket-listen listener 3)
           ;; Rejecting the peer must close the connection without sending a byte.
           (handler-case
               (progn (request path "lab" "GET" target
                               :verify-peer (lambda (socket) (declare (ignore socket))
                                              (fail "untrusted")))
                      (error "Ignored peer rejection"))
             (broker-error (e) (assert (equal "untrusted" (broker-error-code e)))))
           (let ((peer (sb-bsd-sockets:socket-accept listener)))
             (unwind-protect
                  (assert (null (read-byte (sb-bsd-sockets:socket-make-stream
                                            peer :input t :element-type '(unsigned-byte 8)
                                            :timeout 5) nil)))
               (sb-bsd-sockets:socket-close peer)))
           (flet ((serve ()
                    (let ((peer (sb-bsd-sockets:socket-accept listener)))
                      (unwind-protect
                           (let ((stream (sb-bsd-sockets:socket-make-stream
                                          peer :input t :output t :timeout 5
                                          :element-type '(unsigned-byte 8))))
                             (multiple-value-bind (query bytes) (read-frame stream)
                               (write-frame stream (obj "status" 403 "filtered" t
                                                        "headers" (getv query "headers"))
                                            bytes)
                               query))
                        (sb-bsd-sockets:socket-close peer)))))
             (let ((worker (sb-thread:make-thread #'serve)))
               (multiple-value-bind (status returned bytes filtered)
                   (request path "lab" "PATCH" target :headers headers :body body)
                 (assert (= status 403))
                 (assert (equal returned headers))
                 (assert (equalp bytes body))
                 (assert filtered))
               (let ((query (sb-thread:join-thread worker)))
                 (assert (equal (getv query "profile") "lab"))
                 (assert (equal (getv query "method") "PATCH"))
                 (assert (equal (getv query "target") target))))))
      (sb-bsd-sockets:socket-close listener))))

(defun test-wire ()
  (let* ((directory (sb-posix:mkdtemp "/tmp/cgb-wire-XXXXXX"))
         (file (concatenate 'string directory "/input"))
         (socket (concatenate 'string directory "/socket")))
    (unwind-protect
         (progn (test-wire-input file) (test-wire-client socket) t)
      (ignore-errors (sb-posix:unlink file))
      (ignore-errors (sb-posix:unlink socket))
      (sb-posix:rmdir directory))))
