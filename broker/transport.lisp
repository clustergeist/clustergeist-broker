(in-package #:clustergeist-broker)

;;; One fresh curl transfer per call. The profile fixes the URL. The request
;;; target is an opaque HTTP/1.1 string, never resolved or appended to a URL.
(defconstant +http-header-limit+ 65536)
(defconstant +http-body-limit+ (* 16 1024 1024))

(defun ascii-digits-p (s)
  (and (plusp (length s)) (every (lambda (c) (char<= #\0 c #\9)) s)))

(defun http-host-p (host)
  (let ((labels (split #\. host)))
    (and (<= 1 (length host) 253)
         (loop for label in labels always
               (and (<= 1 (length label) 63)
                    (char/= #\- (char label 0))
                    (char/= #\- (char label (1- (length label))))
                    (every (lambda (c) (and (< (char-code c) 128)
                                            (or (alphanumericp c) (char= c #\-))))
                           label)))
         ;; Avoid alternative numeric address spellings interpreted by curl.
         (or (not (every (lambda (s) (or (ascii-digits-p s)
                                         (and (> (length s) 2) (string-equal s "0x" :end1 2))))
                         labels))
             (and (= (length labels) 4)
                  (every (lambda (s) (and (ascii-digits-p s) (<= (length s) 3)
                                          (or (= (length s) 1) (char/= #\0 (char s 0)))
                                          (<= (parse-integer s) 255))) labels))))))

(defun check-origin (origin)
  (flet ((invalid () (fail "invalid-origin")))
    (unless (and (stringp origin) (<= 9 (length origin) 267)
                 (string-equal "https://" origin :end2 8)) (invalid))
    (let* ((v6 (char= #\[ (char origin 8)))
           (end (if v6 (1+ (or (position #\] origin) (invalid)))
                    (or (position #\: origin :start 8) (length origin)))))
      (unless (if v6
                  (let ((addr (subseq origin 9 (1- end))))
                    (and (find #\: addr)
                         (every (lambda (c) (find c "0123456789abcdefABCDEF:")) addr)
                         (ignore-errors (sb-bsd-sockets:make-inet6-address addr))))
                  (http-host-p (subseq origin 8 end)))
        (invalid))
      (when (< end (length origin))
        (let ((port (subseq origin (1+ end))))
          (unless (and (char= (char origin end) #\:) (<= (length port) 5)
                       (ascii-digits-p port) (<= 1 (parse-integer port) 65535))
            (invalid))))))
  origin)

(defun http-token-p (s)
  (and (stringp s) (plusp (length s))
       (every (lambda (c) (and (< (char-code c) 128)
                               (or (alphanumericp c) (find c "!#$%&'*+-.^_`|~")))) s)))

(defun http-value-p (s)
  (every (lambda (c) (or (char= c #\Tab) (<= 32 (char-code c) 126))) s))

(defparameter *framing-fields*
  '("Host" "Content-Length" "Connection" "Keep-Alive" "Proxy-Connection"
    "Proxy-Authenticate" "Proxy-Authorization" "TE" "Trailer" "Transfer-Encoding"
    "Upgrade" "HTTP2-Settings" "Expect"))

(defparameter *authentication-fields*
  '("Authorization" "Cookie" "Cookie2" "X-Auth-Token" "X-Api-Key" "X-Access-Tokens"))

(defun header-key (name)
  (string-downcase (substitute #\- #\_ name)))

(defun reserved-auth-field-p (name)
  (or (member name *authentication-fields* :test #'string-equal)
      (and (uiop:string-prefix-p "x-" name)
           (or (uiop:string-suffix-p name "-user-token")
               (uiop:string-suffix-p name "-user-name")))))

(defun check-http-fields (headers auth-p &optional injected)
  (loop with bytes = 0 for field in headers for index from 1 do
    (unless (and (<= index 128) (typep field '(cons string string))
                 (http-token-p (car field)) (http-value-p (cdr field))
                 (<= (incf bytes (+ 4 (length (car field)) (length (cdr field))))
                     +http-header-limit+))
      (fail "invalid-headers"))
    ;; Some frameworks canonicalize underscores to hyphens before lookup.
    (let ((name (header-key (car field))))
      (when (or (member name *framing-fields* :test #'string-equal)
                (and (not auth-p) (or (reserved-auth-field-p name)
                                      (member name injected :test #'equal)))
                (string-equal name "Range")
                (and (string-equal name "Accept-Encoding")
                     (not (string-equal (cdr field) "identity"))))
        (fail "conflicting-header")))))

(defun strict-path-p (target)
  "Accept unambiguous ASCII paths without changing the forwarded target."
  (and (stringp target)
       (let* ((end (or (position #\? target) (length target)))
              (path (subseq target 0 end)))
         (and (plusp end) (char= (char path 0) #\/)
              (every (lambda (c)
                       (or (char<= #\a c #\z) (char<= #\A c #\Z)
                           (char<= #\0 c #\9) (find c "-._~/")))
                     path)
              (not (search "//" path))
              (notany (lambda (segment) (member segment '("." "..") :test #'equal))
                      (split #\/ path))))))
(defun check-request (method target headers body &optional injected)
  (unless (and (http-token-p method) (<= (length method) 64)
               (not (member method '("CONNECT" "TRACE" "TRACK") :test #'string-equal))
               (stringp target) (<= 1 (length target) 8192)
               (char= #\/ (char target 0))
               (or (= 1 (length target)) (char/= #\/ (char target 1)))
               (every (lambda (c) (and (<= 33 (char-code c) 126)
                                       (not (find c "#\\")))) target)
               (listp headers) (typep body '(vector (unsigned-byte 8)))
               (<= (length body) +http-body-limit+)
               (or (zerop (length body)) (not (string-equal method "HEAD"))))
    (fail "invalid-request"))
  (check-http-fields headers nil injected)
  t)

(defun curl-config (method target fields)
  ;; Only quoted single-line arguments. Curl treats a header ending in ':' as
  ;; suppression and one ending in ';' as an explicitly empty field.
  (with-output-to-string (s)
    (flet ((option (key value)
             (format s "~A = \"" key)
             (loop for c across value do
               (when (find c "\\\"") (write-char #\\ s))
               (write-char c s))
             (write-line "\"" s)))
      (option "request" method)
      (option "request-target" target)
      (dolist (name '("User-Agent" "Accept" "Content-Type" "Expect"))
        (unless (assoc name fields :test #'string-equal)
          (option "header" (concatenate 'string name ":"))))
      (dolist (field fields)
        (option "header" (if (every (lambda (c) (member c '(#\Space #\Tab))) (cdr field))
                             (concatenate 'string (car field) ";")
                             (concatenate 'string (car field) ": " (cdr field))))))))

;; A blocked upstream must release capacity promptly on lock or expiry. Only
;; the owning thread kills and reaps its helper, via RUN-CURL's unwind cleanup.
(defvar *check-transfer* nil)

(defun read-curl-output (stream)
  (let ((buffer (make-array 8192 :element-type '(unsigned-byte 8)))
        (limit (+ +http-header-limit+ +http-body-limit+ 16))
        (fd (sb-sys:fd-stream-fd stream)) (start 0))
    ;; Read the pipe directly: READ-SEQUENCE may block filling the whole buffer.
    (loop
      (when *check-transfer* (funcall *check-transfer*))
      (when (sb-sys:wait-until-fd-usable fd :input 0.25 nil)
        (let ((n (sb-sys:with-pinned-objects (buffer)
                   (sb-posix:read fd (sb-sys:sap+ (sb-sys:vector-sap buffer) start)
                                  (- (length buffer) start)))))
          (when (zerop n) (return (subseq buffer 0 start)))
          (incf start n)
          (when (= start limit) (fail "response-too-large"))
          (when (= start (length buffer))
            (setf buffer (adjust-array buffer (min limit (* 2 start))))))))))

(defun run-curl (origin ca method config body)
  ;; stdin carries raw data. A separate pipe carries the config, including all
  ;; headers and the target. Do not expose either through argv or the environment.
  (multiple-value-bind (reader writer) (sb-posix:pipe)
    (let (process)
      (unwind-protect
           (let ((args (append
                        '("--disable" "--silent" "--globoff" "--http1.1" "--proto" "=https"
                          "--connect-timeout" "5" "--max-time" "30" "--include"
                          "--write-out" "\\n%{size_download}" "--max-filesize")
                        (list (princ-to-string +http-body-limit+))
                        ;; Disable curl's compiled-in CA directory for custom CAs.
                        (when ca (list "--cacert" ca "--capath" "/dev/null"))
                        (list "--config" (format nil "/proc/self/fd/~D" reader))
                        (cond ((string= method "HEAD") '("--head"))
                              ((plusp (length body)) '("--data-binary" "@-")))
                        (list "--url" origin))))
             (when *check-transfer* (funcall *check-transfer*))
             (setf process (sb-ext:run-program "/usr/bin/curl" args :environment nil
                                               :preserve-fds (list reader) :wait nil
                                               :input :stream :output :stream :error nil))
             (sb-posix:close reader)
             (setf reader nil)
             (with-open-stream (stream (sb-sys:make-fd-stream writer :output t
                                                              :element-type '(unsigned-byte 8)))
               (setf writer nil)
               (write-sequence (utf8 config) stream))
             (write-sequence body (sb-ext:process-input process))
             (close (sb-ext:process-input process))
             (let ((response (read-curl-output (sb-ext:process-output process))))
               (sb-ext:process-wait process)
               (case (sb-ext:process-exit-code process)
                 (0 response)
                 (28 (fail "upstream-timeout"))
                 (63 (fail "response-too-large"))
                 (otherwise (fail "transport-error")))))
        (when reader (sb-posix:close reader))
        (when writer (sb-posix:close writer))
        (when process
          (when (sb-ext:process-alive-p process)
            (ignore-errors (sb-ext:process-kill process sb-posix:sigkill))
            (sb-ext:process-wait process))
          (sb-ext:process-close process))))))

(defun end-to-end-fields (status fields)
  (let ((omit *framing-fields*))
    (loop for (name . value) in fields do
      (cond ((string-equal name "Connection")
             (dolist (field (split #\, value))
               (push (string-trim '(#\Space #\Tab) field) omit)))
            ((or (and (string-equal name "Content-Encoding") (not (string-equal value "identity")))
                 (and (string-equal name "Transfer-Encoding") (not (string-equal value "chunked")))
                 (and (string-equal name "Content-Range") (/= status 416)))
             (fail "unsupported-response"))))
    (when (= status 206) (fail "unsupported-response"))
    (remove-if (lambda (pair) (member (car pair) omit :test #'string-equal)) fields)))

(defun parse-curl-response (data)
  (let ((start 0) (limit (min (length data) +http-header-limit+)))
    (labels ((invalid () (fail "invalid-response"))
             (line ()
               (let ((lf (position 10 data :start start :end limit)))
                 (unless (and lf (> lf start) (= 13 (aref data (1- lf)))) (invalid))
                 (prog1 (text (subseq data start (1- lf))) (setf start (1+ lf)))))
             (status ()
               (let ((s (line)))
                 (unless (and (>= (length s) 12) (member (subseq s 0 9) '("HTTP/1.1 " "HTTP/1.0 ") :test #'string=)
                              (or (= (length s) 12) (char= (char s 12) #\Space))
                              (ascii-digits-p (subseq s 9 12))) (invalid))
                 (parse-integer s :start 9 :end 12)))
             (fields ()
               (loop for s = (line) for index from 1 until (zerop (length s))
                     collect (let* ((i (or (position #\: s) (invalid)))
                                    (name (subseq s 0 i))
                                    (value (string-trim '(#\Space #\Tab) (subseq s (1+ i)))))
                               (unless (and (<= index 128) (http-token-p name) (http-value-p value))
                                 (invalid))
                               (cons name value)))))
      ;; Skip informational messages. Curl decodes chunk framing. Check its
      ;; byte count so trailers can never be appended to a response body.
      (loop for status = (status) for fields = (fields) do
        (unless (and (<= 100 status 599) (/= status 101)) (invalid))
        (when (>= status 200)
          (let ((end (position 10 data :start start :from-end t)))
            (unless (and end (<= (- (length data) end) 9)) (invalid))
            (let ((count (text (subseq data (1+ end)))))
              (unless (and (ascii-digits-p count) (= (parse-integer count) (- end start)))
                (invalid)))
            (when (> (- end start) +http-body-limit+) (fail "response-too-large"))
            (return (values status (end-to-end-fields status fields) (subseq data start end)))))))))

(defun https (origin ca method target headers body auth-headers)
  (check-origin origin)
  (when ca (trusted-broker-path ca))
  (check-request method target headers body)
  (check-http-fields auth-headers t)
  (let ((config (curl-config method target (append headers auth-headers))))
    (handler-case
        (sb-sys:with-deadline (:seconds 35)
          (parse-curl-response (run-curl origin ca method config body)))
      (sb-sys:deadline-timeout () (fail "upstream-timeout"))
      (broker-error (e) (error e))
      (error () (fail "transport-error")))))
