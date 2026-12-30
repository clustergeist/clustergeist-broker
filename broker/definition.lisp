(in-package #:clustergeist-broker)

(defconstant +definition-limit+ 16384)
(defstruct definition text label credential kind inject header-keys templates response)

(defun definition-digest (definition)
  (with-input-from-string (input (definition-text definition)) (sha256-input input)))

(defun require-definition (condition)
  (unless condition (fail "invalid-definition")))

(defun definition-fields (object &rest allowed)
  (require-definition
   (and (hash-table-p object)
        (loop for key being the hash-keys of object always (member key allowed :test #'equal)))))

(defun definition-array (items min max)
  (require-definition (and (vectorp items) (not (stringp items)) (<= min (length items) max))))

(defun definition-string-p (value max)
  (and (stringp value) (<= 1 (length value) max)
       (every (lambda (c) (char<= #\Space c #\~)) value)))

(defun validate-credential (credential)
  (let ((kind (getv credential "kind")) (expiry (getv credential "expiry")))
    (cond ((equal kind "static")
           (definition-fields credential "kind" "expiry")
           (require-definition (member expiry '("jwt" "none") :test #'equal)))
          ((equal kind "password-login")
           (definition-fields credential "kind" "expiry" "path" "usernameField" "passwordField" "tokenField")
           (require-definition
            (and (equal expiry "jwt")
                 (every (lambda (key) (definition-string-p (getv credential key) 128))
                        '("usernameField" "passwordField" "tokenField"))
                 (not (equal (getv credential "usernameField") (getv credential "passwordField")))))
           (check-request "POST" (getv credential "path") nil (utf8 "")))
          (t (fail "invalid-definition")))
    kind))

(defun header-template (value)
  ;; Substituted bytes are never reinterpreted as template syntax.
  (require-definition (definition-string-p value 512))
  (loop with parts and variable
        for start = 0 then (1+ end)
        for open = (position-if (lambda (c) (find c "{}")) value :start start)
        for end = (and open (position #\} value :start open))
        do (when (< start (or open (length value))) (push (subseq value start open) parts))
           (unless open (require-definition variable) (return (nreverse parts)))
           (require-definition end)
           (let ((name (subseq value open (1+ end))))
             (setf variable (cond ((equal name "{secret}") :secret)
                                  ((equal name "{account}") :account)
                                  (t (fail "invalid-definition"))))
             (push variable parts))))

(defun compile-injections (rules)
  (definition-array rules 1 16)
  (let (keys templates)
    (loop for rule across rules for name = (getv rule "header") do
      (definition-fields rule "header" "value")
      (require-definition (and (http-token-p name) (<= (length name) 128)))
      (let ((key (header-key name)))
        (require-definition (not (or (member key keys :test #'equal)
                                     (member key *framing-fields* :test #'string-equal)
                                     (member key '("range" "accept-encoding") :test #'equal))))
        (push key keys))
      (push (header-template (getv rule "value")) templates))
    (require-definition (some (lambda (parts) (member :secret parts)) templates))
    (values (nreverse keys) (nreverse templates))))

(defun validate-selector (selector)
  "Validate the decoded vector, retained as the executable selector.
No selector parsing or validation is needed when processing replies."
  (definition-array selector 0 32)
  (loop for step across selector do
    (require-definition
     (or (eq step :null)
         (and (integerp step) (<= 0 step))
         (and (stringp step) (<= (length (utf8 step)) 128))))))

(defun validate-selector-list (selectors)
  (definition-array selectors 0 128)
  (loop for selector across selectors do (validate-selector selector)))

(defun validate-response-headers (headers)
  (definition-array headers 0 128)
  (loop for name across headers do
    (require-definition (and (http-token-p name) (<= (length (utf8 name)) 128)))))

(defun validate-response (response credential kind)
  (definition-fields response "redactJson" "issuedTokens" "redactHeaders"
                     "dropHeaders" "editPlainText" "redactLines")
  (dolist (key '("redactJson" "issuedTokens"))
    (multiple-value-bind (value present) (gethash key response)
      (when present (validate-selector-list value))))
  (dolist (key '("redactHeaders" "dropHeaders"))
    (multiple-value-bind (value present) (gethash key response)
      (when present (validate-response-headers value))))
  (let ((redact (getv response "redactHeaders"))
        (drop (getv response "dropHeaders")))
    (when redact
      (loop for name across redact do
        (require-definition
         (and (not (member name *framing-fields* :test #'string-equal))
              (not (member name '("content-type" "content-encoding" "content-range"
                                  "etag" "last-modified" "digest" "content-digest"
                                  "repr-digest" "content-md5")
                           :test #'string-equal))
              (not (and drop (find name drop :test #'string-equal))))))))
  (multiple-value-bind (value present) (gethash "editPlainText" response)
    (when present (require-definition (member value '(t :false)))))
  (multiple-value-bind (lines present) (gethash "redactLines" response)
    (when present
      (definition-array lines 0 128)
      (loop for line across lines do
        (definition-fields line "in" "prefix")
        (let ((prefix (getv line "prefix")))
          (require-definition
           (and (stringp prefix) (<= 1 (length (utf8 prefix)) 128)
                (notany (lambda (c) (find c '(#\Return #\Newline))) prefix))))
        (multiple-value-bind (selector found) (gethash "in" line)
          (when found (validate-selector selector))))))
  (when (equal kind "password-login")
    (let ((issued (getv response "issuedTokens"))
          (token-field (getv credential "tokenField")))
      (require-definition
       (and issued
            (some (lambda (path)
                    (and (= (length path) 1) (equal (aref path 0) token-field)))
                  issued))))))

(defun parse-definition (text)
  (unless (stringp text) (fail "invalid-definition"))
  (let ((size (handler-case (length (utf8 text))
                (error () (fail "invalid-definition")))))
    (when (> size +definition-limit+) (fail "definition-too-large")))
  (let* ((data (handler-case (decode-json text :reject-duplicates t)
                 (error () (fail "invalid-definition"))))
         (label (getv data "label")) (credential (getv data "credential"))
         (inject (getv data "inject")))
    (definition-fields data "version" "label" "credential" "inject" "response")
    (require-definition (and (eql 3 (getv data "version")) (definition-string-p label 64)))
    (let* ((response (multiple-value-bind (value present) (gethash "response" data)
                       (if present value (obj))))
           (kind (handler-case (validate-credential credential)
                   (broker-error () (fail "invalid-definition")))))
      (validate-response response credential kind)
      (let ((canonical (encode-json data :canonical t)))
        (when (> (length (utf8 canonical)) +definition-limit+) (fail "definition-too-large"))
        (multiple-value-bind (keys templates) (compile-injections inject)
          (make-definition :text canonical :label label :credential credential :kind kind
                           :inject inject :header-keys keys :templates templates
                           :response response))))))
