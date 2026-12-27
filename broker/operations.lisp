(in-package #:clustergeist-broker)

;;; Responses are untrusted even on error. Inspect decoded strings as well as
;;; bytes so JSON escapes, object keys and numeric coercion cannot hide echoes.
(defun response-secrets (record auth-headers)
  (let ((secrets (list (getv record "secret"))))
    (loop for (name . value) in auth-headers
          unless (string-equal name "X-SLURM-USER-NAME")
            do (pushnew (if (string-equal name "Authorization")
                            (subseq value (length "Bearer ")) value)
                        secrets :test #'equal))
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

(defun field-name (key)
  (remove-if-not #'alphanumericp (string-downcase key)))

(defun credential-field-p (name)
  (member name '("authorization" "proxyauthorization" "password" "passwd" "passphrase"
                 "privatekey" "apikey" "secretkey" "clientsecret" "secret" "credentials"
                 "accesstoken" "refreshtoken" "idtoken" "authtoken" "token" "jwt" "xauthtoken"
                 "cookie" "setcookie" "sessionid" "xslurmusertoken" "xapikey" "xaccesstokens")
          :test #'equal))

(defun private-header-p (header)
  (let ((name (field-name (car header))))
    (or (credential-field-p name)
        (member name '("authenticationinfo" "proxyauthenticationinfo" "xauth" "xsessionid")
                :test #'equal)
        (and (member name '("location" "contentlocation" "link") :test #'equal)
             (some (lambda (param) (search param (cdr header) :test #'char-equal))
                   '("token=" "password=" "api_key=" "apikey=" "client_secret=")))
        (some (lambda (fragment) (search fragment name))
              '("cookie" "token" "credential" "apikey" "authorization" "secret" "password" "jwt")))))

;;; Adapted from cl-luna-client's redaction rules. Match sensitive fields
;;; recursively, including private free text, without enumerating public fields.
(defun luna-private-p (name value)
  (cond ((equal name "passwordset") (not (member value '(t :false :null))))
        ((equal name "mounts") (or (not (vectorp value)) (stringp value)))
        (t (or (member name '("auth" "pwd" "bmcpass" "bmcpwd" "ipmipass" "secrets"
                              "authheader" "authheaders" "psk" "sshpass" "headers" "message"
                              "detail" "traceback" "error" "errors" "stdout" "stderr" "content"
                              "contents" "encoded" "decoded" "payload" "excerpt" "preview"
                              "notes" "comment" "comments" "description" "info" "options"
                              "kerneloptions" "prescript" "partscript" "postscript" "scripts"
                              "ztpconfig" "disklayout" "grabfilesystems" "grabexclude"
                              "osimagefilter" "snmpcommunity" "community") :test #'equal)
               (some (lambda (fragment) (search fragment name))
                     '("password" "passwd" "passphrase" "privatekey" "token" "cookie"
                       "encodedcontent" "decodedcontent" "authorization"))))))

(defun check-luna-container (name item parents)
  ;; A scalar in place of a record would bypass per-field redaction. Check
  ;; only sensitive containers. New fields inside records need no schema.
  (flet ((check-entries (entries)
           (unless (or (eq entries :null)
                       (and (vectorp entries) (not (stringp entries))
                            (every #'hash-table-p entries)))
             (fail "filter_failed"))))
    (let ((parent (first parents)))
      (cond ((and (equal parent "config") (equal name "secrets"))
             (unless (or (eq item :null) (hash-table-p item)) (fail "filter_failed")))
            ((and (equal parent "secrets") (equal (second parents) "config"))
             (cond ((equal name "cluster") (check-entries item))
                   ((and (member name '("node" "group") :test #'equal) (not (eq item :null)))
                    (unless (hash-table-p item) (fail "filter_failed"))
                    (loop for entries being the hash-values in item do (check-entries entries)))))
            ((or (and (equal name "files") (equal (second parents) "profiles"))
                 (and (equal name "ready") (equal parent "preview") (equal (second parents) "firmware")))
             (check-entries item))))))
(defun filter-document (document luna)
  "Remove known secret fields in a private parse tree. Return true on change."
  (let ((changed nil))
    (labels ((walk (value parents)
               (cond ((hash-table-p value)
                      (maphash (lambda (key item)
                                 (field value key (field-name key) item parents)) value))
                     ((and (vectorp value) (not (stringp value)))
                      (map nil (lambda (item) (walk item parents)) value))))
             (field (table key name item parents)
               (let ((parent (first parents)))
                 (when luna (check-luna-container name item parents))
                 (cond
                   ;; Descend into these sensitive envelopes instead of dropping
                   ;; all their metadata. Apply the same checks at every depth.
                   ((and luna (hash-table-p item)
                         (or (and (equal parent "config") (equal name "secrets"))
                             (and (equal parent "firmware") (equal name "preview"))))
                    (walk item (cons name parents)))
                   ((or (credential-field-p name) (and luna (luna-private-p name item))
                        (and luna (equal parent "preview")
                             (member name '("summary" "skipped") :test #'equal))
                        (and luna (or (member "secrets" parents :test #'equal)
                                      (and (member "profiles" parents :test #'equal)
                                           (member "files" parents :test #'equal)))
                             (member name '("extra" "data" "value" "text" "base64" "source" "template")
                                     :test #'equal))
                        (and luna (member "switch" parents :test #'equal)
                             (member name '("read" "rw") :test #'equal)))
                    (setf changed t)
                    (remhash key table))
                   (t (walk item (cons name parents)))))))
      (walk document nil)
      changed)))

(defun inspection-path (target)
  ;; Decode for recognizing credential endpoints only, never for dispatch.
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
  (let ((type (cdr (assoc "Content-Type" headers :test #'string-equal))))
    (or (and type (search "json" type :test #'char-equal))
        ;; Undeclared JSON is common. Don't mistake binary data for a JSON
        ;; document just because its first octet happens to be an opening brace.
        (and (not (and type (search "application/octet-stream" type :test #'char-equal)))
             (let ((start (position-if-not (lambda (b) (member b '(32 9 10 13))) body)))
               (and start (member (aref body start) '(123 91 34))))))))

(defun filter-response (record auth-headers target status headers body)
  "Return end-to-end headers, body octets and a separate partial-response flag.
The transport has already rejected encoded and partial representations."
  (let* ((path (inspection-path target))
         (service (getv record "service"))
         (luna (or (equal service "luna") (and (equal service "trixd") (search "/luna/" path))))
         (secrets (response-secrets record auth-headers))
         (out (remove-if #'private-header-p headers))
         (filtered (/= (length out) (length headers))))
    (when (and (<= 200 status 299)
               (or (uiop:string-suffix-p (string-right-trim "/" path) "/token")
                   (and (equal service "trixd") (search "/auth/node/" path))))
      (fail "unsafe_response"))
    (loop for (name . value) in headers do (reject-echo name secrets) (reject-echo value secrets))
    (when (plusp (length body))
      (when (some (lambda (secret) (search (utf8 secret) body)) secrets) (fail "unsafe_response"))
      (when (or luna (json-response-p headers body))
        (let ((json (handler-case (decode-json (text body) :reject-duplicates t)
                      (error () (fail "filter_failed")))))
          (check-json-echoes json secrets)
          (when (filter-document json luna)
            (setf body (utf8 (encode-json json)) filtered t
                  out (remove-if (lambda (header)
                                   (member (car header) '("Content-Length" "Digest" "Content-Digest"
                                                          "Repr-Digest" "Content-MD5") :test #'string-equal)) out))))))
    (values out body filtered)))
