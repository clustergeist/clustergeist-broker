;;; Independent loopback HTTPS upstream for tests/broker-daemon.lisp.
(require :sb-bsd-sockets)
(require :sb-posix)
(sb-alien:load-shared-object "libssl.so.3")

(defpackage #:broker-https-fixture
  (:nicknames #:fixture)
  (:use #:cl #:sb-alien #:sb-bsd-sockets)
  (:export #:call-with-fixture #:origin #:unix-path #:certificate #:history #:wait-for-request
           #:release-request #:wire-method #:wire-target #:wire-headers #:wire-body))
(in-package #:broker-https-fixture)

(define-alien-routine "TLS_server_method" (* t))
(define-alien-routine "SSL_CTX_new" (* t) (method (* t)))
(define-alien-routine "SSL_CTX_free" void (ctx (* t)))
(define-alien-routine "SSL_CTX_use_certificate_file" int (ctx (* t)) (file c-string) (type int))
(define-alien-routine "SSL_CTX_use_PrivateKey_file" int (ctx (* t)) (file c-string) (type int))
(define-alien-routine "SSL_new" (* t) (ctx (* t)))
(define-alien-routine "SSL_free" void (ssl (* t)))
(define-alien-routine "SSL_set_fd" int (ssl (* t)) (fd int))
(define-alien-routine "SSL_accept" int (ssl (* t)))
(define-alien-routine "SSL_shutdown" int (ssl (* t)))
(define-alien-routine "SSL_read" int (ssl (* t)) (buffer (* unsigned-char)) (size int))
(define-alien-routine "SSL_write" int (ssl (* t)) (buffer system-area-pointer) (size int))

(defstruct (fixture (:conc-name nil))
  origin unix-path certificate history
  (mutex (sb-thread:make-mutex))
  (arrived (sb-thread:make-semaphore))
  (release (sb-thread:make-semaphore)))

(defun wait-for-request (fixture)
  (assert (sb-thread:wait-on-semaphore (arrived fixture) :timeout 5)))

(defun release-request (fixture)
  (sb-thread:signal-semaphore (release fixture)))

(defstruct wire method target headers body)

(defun read-wire (ssl)
  ;; Only Content-Length framing is expected, with one request per connection.
  (labels ((octet (&optional first-byte)
             (with-alien ((byte unsigned-char))
               (unless (= 1 (ssl-read ssl (addr byte) 1))
                 ;; Certificate rejection can disconnect after SSL_accept.
                 (if first-byte (return-from read-wire nil) (error "Truncated fixture request")))
               byte))
           (line (&optional request-line)
             (with-output-to-string (out)
               (loop for i below 8192 for b = (octet (and request-line (zerop i)))
                     when (= b 13) do (assert (= 10 (octet))) (return)
                     do (write-char (code-char b) out)
                     finally (error "Fixture line too long")))))
    (destructuring-bind (method target version) (uiop:split-string (line t))
      (assert (string= version "HTTP/1.1"))
      (let* ((headers (loop for h = (line) for colon = (position #\: h)
                            until (zerop (length h))
                            collect (cons (subseq h 0 colon)
                                          (string-left-trim '(#\Space #\Tab) (subseq h (1+ colon))))))
             (length (parse-integer (or (cdr (assoc "Content-Length" headers :test #'string-equal)) "0")))
             (body (make-array (the (integer 0 1048576) length) :element-type '(unsigned-byte 8))))
        (dotimes (i length) (setf (aref body i) (octet)))
        (make-wire :method method :target target :headers headers :body body)))))

(defun bytes (string)
  (sb-ext:string-to-octets string :external-format :utf-8))

(defun answer (fixture wire)
  (let ((target (wire-target wire)))
    (cond ((string= target "/hold")
           (sb-thread:signal-semaphore (arrived fixture))
           (assert (sb-thread:wait-on-semaphore (release fixture) :timeout 10))
           (values "200 OK" (bytes "completed")))
          ((string= target "/redirect")
           (values "307 Temporary Redirect" (bytes "redirect") '("Location: /not-followed")))
          ((string= target "/denied")
           (values "403 Forbidden" (bytes "{\"new_field\": 3, \"detail\":\"denied\"}")))
          ((string= target "/cookies")
           (values "200 OK" (bytes "ok") '("Set-Cookie: sid=fixture" "Authorization: dummy"
                                              "X-Grant: unused" "X-Actor: unused")))
          ((member target '("/document" "/issue" "/issue?status=403") :test #'string=)
           (values (if (string= target "/issue?status=403") "403 Forbidden" "200 OK")
                   (bytes "{\"result\":{\"token\":\"new\",\"id\":7},\"owner\":\"sam\"}")
                   '("Content-Type: application/json" "Digest: fixture")))
          ((string= target "/boot/node1")
           (values "200 OK" (bytes "boot script") '("Content-Type: text/plain")))
          ((member target '("/protected/name" "/protected/name?status=403" "/%69ssue") :test #'string=)
           (values (if (search "status=403" target) "403 Forbidden" "200 OK")
                   (bytes "{\"owner\":\"sam\"}")
                   '("Content-Type: text/html; charset=utf-8" "Digest: fixture")))
          ((string= target "/protected/broken")
           (values "500 Internal Server Error" (bytes "invalid")))
          ((string= target "/echo-credential")
           (let ((credential (subseq (cdr (assoc "X-Grant" (wire-headers wire) :test #'string-equal)) 4)))
             (values "403 Forbidden" (bytes (format nil "{\"detail\":\"denied ~A\"}" credential))
                     (list "Content-Type: application/json" "ETag: stale"
                           (format nil "Location: /retry?key=~A" credential)))))
          ((string= target "/secret-echo")
           (values "200 OK" (wire-body wire) '("Content-Type: application/json")))
          ((string= target "/broken")
           (values "200 OK" (bytes "invalid") '("Content-Type: application/json")))
          (t (values "200 OK" (wire-body wire))))))

(defun write-response (ssl status body headers)
  (let* ((lines (append (list (format nil "HTTP/1.1 ~A" status)
                              (format nil "Content-Length: ~D" (length body))
                              "Connection: close" "X-Unknown: kept")
                        headers (list "")))
         (head (with-output-to-string (out)
                 (dolist (line lines) (format out "~A~C~C" line #\Return #\Newline))))
         (buffer (concatenate '(simple-array (unsigned-byte 8) (*)) (bytes head) body)))
    (sb-sys:with-pinned-objects (buffer)
      (ssl-write ssl (sb-sys:vector-sap buffer) (length buffer)))))

(defun serve-once (ctx fixture socket)
  (let ((ssl (ssl-new ctx)))
    (unwind-protect
         (progn
           (assert (= 1 (ssl-set-fd ssl (socket-file-descriptor socket))))
           (when (= 1 (ssl-accept ssl))
             (let ((wire (read-wire ssl)))
               (when wire
                 (sb-thread:with-mutex ((mutex fixture)) (push wire (history fixture)))
                 (multiple-value-bind (status body headers) (answer fixture wire)
                   (write-response ssl status body headers))
                 (ssl-shutdown ssl)))))
      (ssl-free ssl)
      (socket-close socket))))

(defun run-listener (ctx fixture listener thunk)
  (if (unix-path fixture)
      (socket-bind listener (unix-path fixture))
      (progn
        (socket-bind listener #(127 0 0 1) 0)
        (setf (origin fixture) (format nil "https://127.0.0.1:~D" (nth-value 1 (socket-name listener))))))
  (socket-listen listener 16)
  (let* ((workers nil)
         (acceptor
           (sb-thread:make-thread
            (lambda ()
              (loop for socket = (handler-case (socket-accept listener) (socket-error () nil))
                    while socket do
                      (let ((client socket))
                        (push (sb-thread:make-thread (lambda () (serve-once ctx fixture client)))
                              workers)))))))
    (unwind-protect (funcall thunk fixture)
      (socket-shutdown listener :direction :io)
      (sb-thread:join-thread acceptor)
      (dolist (worker workers) (sb-thread:join-thread worker)))))

(defun call-with-fixture (directory thunk &key unix-port)
  "When UNIX-PORT is supplied, use a local stream and that port in the synthetic origin."
  (let* ((ca (concatenate 'string directory "/ca.pem"))
         (key (concatenate 'string directory "/key.pem"))
         (fixture (make-fixture :certificate ca
                                :unix-path (when unix-port (concatenate 'string directory "/https.sock"))
                                :origin (when unix-port (format nil "https://127.0.0.1:~D" unix-port))))
         (listener (if unix-port (make-instance 'local-socket :type :stream)
                       (make-instance 'inet-socket :type :stream :protocol :tcp)))
         (ctx (ssl-ctx-new (tls-server-method))))
    (unwind-protect
         (progn
           (uiop:run-program (list "openssl" "req" "-x509" "-newkey" "ec"
                                   "-pkeyopt" "ec_paramgen_curve:P-256" "-nodes" "-days" "1"
                                   "-subj" "/CN=fixture" "-addext" "subjectAltName=IP:127.0.0.1"
                                   "-keyout" key "-out" ca))
           ;; OpenSSL inherits the test runner's umask, which may allow group writes.
           (sb-posix:chmod ca #o600)
           (assert (= 1 (ssl-ctx-use-certificate-file ctx ca 1)))
           (assert (= 1 (ssl-ctx-use-privatekey-file ctx key 1)))
           (delete-file key)
           (run-listener ctx fixture listener thunk))
      (socket-close listener)
      (ssl-ctx-free ctx))))
