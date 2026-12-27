(in-package #:clustergeist-broker)

(defconstant +definition-limit+ 16384)
(defstruct definition text label credential kind inject header-keys templates deny-paths filter)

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

(defun validate-denials (rules)
  (definition-array rules 0 32)
  (loop for rule across rules do
    (definition-fields rule "equals" "suffix" "contains")
    (require-definition (and (= 1 (hash-table-count rule))
                             (loop for path being the hash-values of rule
                                   always (definition-string-p path 512))))))

(defun parse-definition (text)
  (unless (stringp text) (fail "invalid-definition"))
  (when (> (length (utf8 text)) +definition-limit+) (fail "definition-too-large"))
  (let* ((data (handler-case (decode-json text :reject-duplicates t)
                 (error () (fail "invalid-definition"))))
         (label (getv data "label")) (credential (getv data "credential"))
         (inject (getv data "inject")) (response (or (getv data "response") (obj)))
         (deny (or (getv response "denyPaths") #())) (filter (getv response "filter")))
    (definition-fields data "version" "label" "credential" "inject" "response")
    (require-definition (and (eql 1 (getv data "version")) (definition-string-p label 64)))
    (definition-fields response "denyPaths" "filter")
    (validate-denials deny)
    (when filter (validate-filter filter))
    (let ((canonical (encode-json data :canonical t))
          (kind (handler-case (validate-credential credential)
                  (broker-error () (fail "invalid-definition")))))
      (when (> (length (utf8 canonical)) +definition-limit+) (fail "definition-too-large"))
      (multiple-value-bind (keys templates) (compile-injections inject)
        (make-definition :text canonical :label label :credential credential :kind kind
                         :inject inject :header-keys keys :templates templates
                         :deny-paths deny :filter filter)))))
