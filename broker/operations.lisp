(in-package #:clustergeist-broker)

;;; Responses are untrusted even on error. Inspect decoded strings as well as
;;; bytes so JSON escapes, object keys and numeric coercion cannot hide echoes.
(defun response-secrets (record definition headers token)
  (let ((secrets (list (getv record "secret"))))
    (when token (pushnew token secrets :test #'equal))
    (loop for parts in (definition-templates definition) for header in headers
          when (member :secret parts) do (pushnew (cdr header) secrets :test #'equal))
    secrets))

(defun secret-scalar (secret)
  (cond ((string-equal secret "true") t)
        ((string-equal secret "false") :false)
        ((string-equal secret "null") :null)
        ((every #'digit-char-p secret) (parse-integer secret))
        ((every (lambda (c) (find c "0123456789.+-eE")) secret)
         (ignore-errors (decode-json secret)))))

(defun reject-echo (string secrets)
  (when (some (lambda (secret) (search secret string)) secrets)
    (fail "unsafe_response")))

(defun check-json-echoes (document secrets)
  (let ((scalars (remove nil (mapcar #'secret-scalar secrets))))
    (labels ((check (value)
               (typecase value
                 (string (reject-echo value secrets))
                 (hash-table (maphash (lambda (key item) (check key) (check item)) value))
                 (vector (map nil #'check value))
                 (t (when (member value scalars :test #'equalp) (fail "unsafe_response"))))))
      (check document))))

(defun private-header-p (header definition)
  (let ((name (field-name (car header))))
    (or (member (header-key (car header)) (definition-header-keys definition) :test #'equal)
        (member name '("authenticationinfo" "proxyauthenticationinfo" "xauth" "xsessionid"
                       "passwd" "passphrase" "privatekey" "sessionid") :test #'equal)
        (and (member name '("location" "contentlocation" "link") :test #'equal)
             (some (lambda (param) (search param (cdr header) :test #'char-equal))
                   '("token=" "password=" "api_key=" "apikey=" "client_secret=")))
        (some (lambda (fragment) (search fragment name))
              '("cookie" "token" "credential" "apikey" "authorization" "secret" "password" "jwt")))))

(defun inspection-path (target)
  ;; Decode for policy selection only, never for dispatch.
  (let ((end (or (position #\? target) (length target))))
    (string-downcase
     (with-output-to-string (out)
       (loop for i from 0 below end for c = (char target i)
             do (if (and (char= c #\%) (< (+ i 2) end)
                         (digit-char-p (char target (1+ i)) 16)
                         (digit-char-p (char target (+ i 2)) 16))
                    (progn (write-char (code-char (parse-integer target :start (1+ i) :end (+ i 3)
                                                                :radix 16)) out)
                           (incf i 2))
                    (write-char c out)))))))

(defun json-response-p (headers body)
  (flet ((declared (type)
           (some (lambda (header) (and (string-equal "Content-Type" (car header))
                                       (search type (cdr header) :test #'char-equal))) headers)))
    (or (declared "json")
        ;; Undeclared JSON is common. Don't mistake binary data for a JSON
        ;; document just because its first octet happens to be an opening brace.
        (and (not (declared "application/octet-stream"))
             (let ((start (position-if-not (lambda (b) (member b '(32 9 10 13))) body)))
               (and start (member (aref body start) '(123 91 34))))))))

(defun rule-applies-p (rule path)
  (let ((paths (getv rule "paths")))
    (or (null paths)
        (loop with trimmed = (string-right-trim "/" path)
              for selector across paths
              for exact = (getv selector "equals") for suffix = (getv selector "suffix")
              thereis (cond (exact (string-equal trimmed (string-right-trim "/" exact)))
                            (suffix (uiop:string-suffix-p trimmed (string-downcase (string-right-trim "/" suffix))))
                            (t (search (getv selector "contains") path :test #'char-equal)))))))

(defun response-rules (definition target)
  ;; Select once per request, without changing the shared profile.
  (let ((filter (definition-filter definition))
        (login (getv (definition-credential definition) "path")))
    (unless filter (return-from response-rules nil))
    (let ((path (inspection-path target)))
      (flet ((applicable (rule) (rule-applies-p rule path))
             (scoped (rule) (getv rule "paths")))
        (let ((shapes (remove-if-not #'applicable (getv filter "shapes")))
              (drops (remove-if-not #'applicable (getv filter "drop"))))
          (values (obj "shapes" shapes "drop" drops)
                  (or (some #'scoped shapes) (some #'scoped drops)
                      (and login (equal (string-right-trim "/" path)
                                        (string-right-trim "/" (inspection-path login)))))))))))

(defun filter-response (record definition auth-headers token target status headers body)
  "Check every status, including error responses, before forwarding bytes."
  (declare (ignore status))
  (let* ((secrets (response-secrets record definition auth-headers token))
         (out (remove-if (lambda (h) (private-header-p h definition)) headers))
         (filtered (/= (length out) (length headers))))
    (loop for (name . value) in headers do (reject-echo name secrets) (reject-echo value secrets))
    (when (plusp (length body))
      (when (some (lambda (secret) (search (utf8 secret) body)) secrets) (fail "unsafe_response"))
      (multiple-value-bind (rules scoped) (response-rules definition target)
        (when (or scoped (eq t (getv (definition-filter definition) "requireJson"))
                  (json-response-p headers body))
          (let ((json (handler-case (decode-json (text body) :reject-duplicates t)
                        (error () (fail "filter_failed")))))
            (check-json-echoes json secrets)
            (when (and scoped (not (or (hash-table-p json) (filter-array-p json))))
              (fail "filter_failed"))
            (when (filter-document json rules)
              (setf body (utf8 (encode-json json)) filtered t
                    out (remove-if (lambda (header)
                                     (member (car header) '("Content-Length" "Digest" "Content-Digest"
                                                            "Repr-Digest" "Content-MD5") :test #'string-equal)) out)))))))
    (values out body filtered)))
