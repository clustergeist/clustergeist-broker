(in-package #:clustergeist-broker)

(defun test-filter ()
  (test-body-secret-injection)
  (test-body-secret-headers)
  (test-response-line-accounting)
  (labels ((definition (response)
             (parse-definition
              (encode-json (obj "version" 3 "label" "test"
                                "credential" (obj "kind" "static" "expiry" "none")
                                "inject" (vector (obj "header" "Authorization" "value" "Bearer {secret}"))
                                "response" response))))
           (check (response input expected &key (fields nil) (secrets nil) (filtered t) expected-fields)
             (multiple-value-bind (out body changed)
                 (filter-response (definition response) fields (utf8 input) secrets)
               (assert (equal expected (text body)))
               (assert (eql filtered changed))
               (when expected-fields (assert (equal expected-fields out)))))
           (reject (response input &key fields secrets)
             (assert (equal "filter_failed"
                            (handler-case
                                (progn (filter-response (definition response) fields (utf8 input) secrets) nil)
                              (broker-error (e) (broker-error-code e)))))))
    ;; Structural selectors, wildcard array steps, Unicode escapes and source preservation.
    (check (obj "redactJson" #(#("rows" :null "secret") #("config")))
           " {\"rows\":[{\"sec\\u0072et\":false,\"public\":1e+2}],\"config\":{\"x\":1},\"other\":null} "
           " {\"rows\":[{\"sec\\u0072et\":\"__REDACTED_BY_CLUSTERGEIST_BROKER__\",\"public\":1e+2}],\"config\":{\"x\":\"__REDACTED_BY_CLUSTERGEIST_BROKER__\"},\"other\":null} ")
    (check (obj "redactJson" #(#("missing"))) "{\"a\":1}" "{\"a\":1}" :filtered nil)
    ;; Values captured in issued-token fields also mask echoes elsewhere and in headers.
    (check (obj "issuedTokens" #(#("token")))
           "{\"token\":\"abcXYZ\",\"echo\":\"before abcXYZ after\"}"
           "{\"token\":\"__REDACTED_BY_CLUSTERGEIST_BROKER__\",\"echo\":\"before __REDACTED_BY_CLUSTERGEIST_BROKER__ after\"}"
           :fields '(("Location" . "/abcXYZ"))
           :expected-fields '(("Location" . "/__REDACTED_BY_CLUSTERGEIST_BROKER__")))
    ;; Decode JSON and URL encodings once while retaining unrelated original bytes.
    (check (obj) "{\"x\":\"prefix s\\u0065cret %73ecret s%65cret suffix\"}"
           "{\"x\":\"prefix __REDACTED_BY_CLUSTERGEIST_BROKER__ __REDACTED_BY_CLUSTERGEIST_BROKER__ __REDACTED_BY_CLUSTERGEIST_BROKER__ suffix\"}"
           :secrets '("secret"))
    (check (obj "redactHeaders" #("X-Private") "dropHeaders" #("X-Drop")) "{}" "{}"
           :fields '(("x-private" . "value") ("X-Drop" . "gone") ("Other" . "ok"))
           :expected-fields '(("x-private" . "__REDACTED_BY_CLUSTERGEIST_BROKER__") ("Other" . "ok")))
    (check (obj "editPlainText" t) "hello secret!" "hello __REDACTED_BY_CLUSTERGEIST_BROKER__!"
           :fields '(("Content-Type" . "text/plain; charset=utf-8") ("ETag" . "tag"))
           :secrets '("secret") :expected-fields '(("Content-Type" . "text/plain; charset=utf-8")))
    (check (obj "redactLines" (vector (obj "prefix" "Password: ")))
           (format nil "ok~%Password: private~%end")
           (format nil "ok~%Password: __REDACTED_BY_CLUSTERGEIST_BROKER__~%end"))
    ;; Every decoded-equal key is visited, not discarded by object decoding.
    (check (obj "redactJson" #(#("x"))) "{\"x\":1,\"\\u0078\":2}"
           "{\"x\":\"__REDACTED_BY_CLUSTERGEIST_BROKER__\",\"\\u0078\":\"__REDACTED_BY_CLUSTERGEIST_BROKER__\"}")
    ;; A JSON content type makes even a non-JSON-looking body a candidate.
    (reject (obj "redactJson" #(#("x"))) "not JSON"
            :fields '(("Content-Type" . "text/plain") ("content-type" . "application/json")))
    (check (obj "redactJson" #(#("x"))) "- unavailable" "- unavailable" :filtered nil)
    (dolist (input '("trueish" "123abc"))
      (reject (obj "redactJson" #(#("x"))) input))
    (check (obj "editPlainText" t) "a+b s%65cret" "__REDACTED_BY_CLUSTERGEIST_BROKER__ __REDACTED_BY_CLUSTERGEIST_BROKER__"
           :fields '(("Content-Type" . "text/plain")) :secrets '("a b" "secret"))
    (reject (obj "redactLines" (vector (obj "prefix" "secret")))
            "secret value" :secrets '("secret"))
    (reject (obj) "binary secret" :secrets '("secret"))))

(defun test-response-line-accounting ()
  (let* ((input (format nil "~{~A~}" (loop repeat 1000 collect (format nil "PASS=~%"))))
         (spans (response-string-spans input))
         (reservations nil))
    (multiple-value-bind (private lines)
        (response-line-ranges input spans '("PASS=") (lambda (amount) (push amount reservations)))
      (assert (null private))
      (assert (= 1000 (length lines)))
      (assert (= 1000 (length reservations)))
      (assert (every (lambda (amount) (= 64 amount)) reservations)))
    ;; A denied reservation must stop before the corresponding span is read.
    (let ((calls 0) (short-spans (subseq spans 0 18)))
      (assert (eq :budget-exhausted
                  (catch 'budget-exhausted
                    (response-line-ranges input short-spans '("PASS=")
                                          (lambda (amount)
                                            (assert (= 64 amount))
                                            (when (> (incf calls) 3) (throw 'budget-exhausted :budget-exhausted)))))))
      (assert (= 4 calls)))))
(defun test-body-secret-injection ()
  (let* ((secrets (obj "rack" (format nil "a~%\"雪")))
         (ref (lambda (path) (obj "pointer" path "secret" "rack")))
         (source " {\"x\":[null,{\"a/b\":null}],\"num\":1e+02} ")
         (refs (vector (funcall ref "/x/0") (funcall ref "/x/1/a~1b")))
         (expected (format nil " {\"x\":[\"a\\n\\\"雪\",{\"a/b\":\"a\\n\\\"雪\"}],\"num\":1e+02} ")))
    (assert (equal expected (text (inject-body-secrets (utf8 source) refs secrets))))
    (assert (equal expected (text (inject-body-secrets (utf8 source) refs secrets :limit (length (utf8 expected))))))
    (assert (handler-case (progn (inject-body-secrets (utf8 source) refs secrets :limit (1- (length (utf8 expected)))) nil)
              (broker-error (e) (equal "invalid-request" (broker-error-code e)))))
    (dolist (bad (list (vector (funcall ref "/x/00"))
                       (vector (funcall ref "/x/2"))
                       (vector (funcall ref "/x/1"))
                       (vector (funcall ref "/x/~2"))
                       (vector (funcall ref "/x/0") (funcall ref "/x/0"))
                       (vector (funcall ref "/x") (funcall ref "/x/0"))
                       (vector (obj "pointer" "/x/0" "secret" "unknown"))))
      (assert (handler-case (progn (inject-body-secrets (utf8 source) bad secrets) nil)
                (broker-error (e) (equal "invalid-request" (broker-error-code e))))))
    ;; Numeric object keys are literal, while array indices are canonical.
    (assert (equal "{\"00\":\"a\\n\\\"雪\",\"array\":[\"a\\n\\\"雪\"]}"
                   (text (inject-body-secrets (utf8 "{\"00\":null,\"array\":[null]}")
                                              (vector (funcall ref "/00") (funcall ref "/array/0")) secrets))))
    ;; Even after the last reference matches, the complete document is validated.
    (dolist (bad '("[null,]" "{\"x\":null,\"y\":1,\"y\":2}"))
      (assert (handler-case
                  (progn (inject-body-secrets (utf8 bad)
                                              (vector (funcall ref (if (char= (char bad 0) #\[) "/0" "/x")))
                                              secrets) nil)
                (broker-error (e) (equal "invalid-request" (broker-error-code e))))))
    (assert (handler-case
                (progn (inject-body-secrets (utf8 "{\"x\":null,\"\\u0078\":null}")
                                            (vector (funcall ref "/x")) secrets) nil)
              (broker-error (e) (equal "invalid-request" (broker-error-code e)))))))

(defun test-body-secret-headers ()
  (let ((definition (make-definition :header-keys '("authorization"))))
    (dolist (headers '((("Content-Type" . "application/json"))
                       (("cOnTeNt-TyPe" . "application/vnd.example+json; charset=UTF-8")
                        ("Content-Encoding" . "identity"))))
      (check-injection-headers headers definition))
    (dolist (headers '(nil
                       (("Content_Type" . "application/json"))
                       (("Content-Type" . "text/plain"))
                       (("Content-Type" . "application/json; charset=latin-1"))
                       (("Content-Type" . "application/json") ("Content_Type" . "application/json"))
                       (("Content-Type" . "application/json") ("Content_Encoding" . "gzip"))
                       (("Content-Type" . "application/json") ("Content_Digest" . "x"))))
      (assert (handler-case (progn (check-injection-headers headers definition) nil)
                (broker-error (e) (equal "conflicting-header" (broker-error-code e))))))
    (setf (definition-header-keys definition) '("content-type"))
    (assert (handler-case (progn (check-injection-headers '(("Content-Type" . "application/json")) definition) nil)
              (broker-error (e) (equal "conflicting-header" (broker-error-code e)))))))
