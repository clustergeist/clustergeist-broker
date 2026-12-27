(in-package #:clustergeist-broker)

(defun auth-header-value-p (value)
  (and (stringp value) (<= 1 (length value) 16384)
       (every (lambda (c) (char<= #\! c #\~)) value)))

(defun jwt-expiry (token)
  "Read the unverified exp claim solely to schedule renewal. Only the upstream
can authenticate this token and authorize the account."
  (when (auth-header-value-p token)
    (ignore-errors
      (destructuring-bind (header payload signature) (split #\. token)
        (when (and (every #'plusp (mapcar #'length (list header payload signature)))
                   (every (lambda (c) (or (alphanumericp c) (find c "-_."))) token))
          (let* ((base64 (concatenate 'string (substitute #\/ #\_ (substitute #\+ #\- payload))
                                      (make-string (mod (- (length payload)) 4)
                                                   :initial-element #\=)))
                 (claims (decode-json (text (decode-base64 base64)) :reject-duplicates t))
                 (exp (getv claims "exp")))
            (when (typep exp '(unsigned-byte 63)) (+ 2208988800 exp))))))))

(defun password-login (record path transport)
  (let ((data (obj "username" (getv record "account") "password" (getv record "secret"))))
    (multiple-value-bind (status headers body)
        (funcall transport (getv record "origin") (getv record "ca") "POST" path
                 '(("Content-Type" . "application/json")) (utf8 (encode-json data)) nil)
      (declare (ignore headers))
      (case status
        ((401 403) (fail "auth_failed"))
        ((200 201)
         (let* ((token (ignore-errors (getv (decode-json (text body) :reject-duplicates t) "token")))
                (expiry (jwt-expiry token)))
           (unless (and expiry (> expiry (get-universal-time))) (fail "unavailable"))
           (values token expiry)))
        (otherwise (fail "unavailable"))))))

(defun bearer-headers (token)
  (list (cons "Authorization" (concatenate 'string "Bearer " token))))

(defun authenticate (record &optional (transport #'https))
  "Authenticate on unlock or renewal. Return injection headers and expiration
in universal time (NIL for an opaque bearer credential). Never replay an API call."
  (let ((service (getv record "service"))
        (account (getv record "account"))
        (secret (getv record "secret")))
    (unless (and (stringp secret) (<= 1 (length secret) 16384)) (fail "auth_failed"))
    (cond
      ((equal service "luna")
       (multiple-value-bind (token expiry) (password-login record "/token" transport)
         (values (list (cons "x-access-tokens" token)) expiry)))
      ((equal service "trixd")
       (multiple-value-bind (token expiry) (password-login record "/api/v1/auth/token" transport)
         (values (bearer-headers token) expiry)))
      ((equal service "slurm")
       (let ((expiry (jwt-expiry secret)))
         (unless (and (auth-header-value-p account) expiry (> expiry (get-universal-time)))
           (fail "auth_failed"))
         (values (list (cons "X-SLURM-USER-NAME" account) (cons "X-SLURM-USER-TOKEN" secret))
                 expiry)))
      ((equal service "bearer")
       (let ((expiry (jwt-expiry secret)))
         (unless (and (auth-header-value-p secret) (or (null expiry) (> expiry (get-universal-time))))
           (fail "auth_failed"))
         (values (bearer-headers secret) expiry)))
      (t (fail "auth_failed")))))
