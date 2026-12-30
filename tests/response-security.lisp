(in-package #:clustergeist-broker)

(defun test-response-security ()
  (let* ((marker +response-marker+)
         (json-fields '(("Content-Type" . "application/json")))
         (rules (obj "redactJson" #(#("missing")))))
    (labels ((filter-bytes (bytes &optional (response rules) (fields json-fields) secrets)
               (filter-response (make-definition :response response) fields bytes secrets))
             (reject (bytes &optional (response rules) (fields json-fields) secrets)
               (assert (equal "filter_failed"
                              (handler-case (progn (filter-bytes bytes response fields secrets) nil)
                                (broker-error (e) (broker-error-code e))))))
             (check (input expected response)
               (multiple-value-bind (fields bytes filtered) (filter-bytes (utf8 input) response)
                 (assert (equal fields json-fields))
                 (assert filtered)
                 (assert (equal (text bytes) expected))
                 (decode-json (text bytes) :preserve-numbers t))))
      ;; Numeric indexes select arrays only, not object members with the same spelling.
      (check "{\"a\":[\"private\"],\"0\":\"public\"}"
             (format nil "{\"a\":[\"~A\"],\"0\":\"public\"}" marker)
             (obj "redactJson" #(#("a" 0))))
      (check "{\"a\":{\"0\":\"private\"},\"0\":\"public\"}"
             (format nil "{\"a\":{\"0\":\"~A\"},\"0\":\"public\"}" marker)
             (obj "redactJson" #(#("a" "0"))))
      (check "\"\"" (format nil "\"~A\"" marker) (obj "redactJson" #(#())))
      ;; BOM and whitespace remain byte-for-byte outside the changed value.
      (let* ((bom (make-array 3 :element-type '(unsigned-byte 8) :initial-contents '(239 187 191)))
             (input (concatenate '(vector (unsigned-byte 8)) bom (utf8 " {\"x\":true} ")))
             (expected (concatenate '(vector (unsigned-byte 8)) bom
                                    (utf8 (format nil " {\"x\":\"~A\"} " marker)))))
        (multiple-value-bind (fields bytes filtered)
            (filter-bytes input (obj "redactJson" #(#("x"))))
          (assert (equal fields json-fields))
          (assert filtered)
          (assert (equalp bytes expected))))
      ;; Candidates must fail before any output, including after provisional issuance.
      (dolist (input '("{\"token\":\"fresh\"" "[1] [2]" "\"\\uD800\""))
        (reject (utf8 input) (obj "issuedTokens" #(#("token")))))
      (reject (make-array 3 :element-type '(unsigned-byte 8) :initial-contents '(123 255 125)))
      ;; Opaque non-UTF-8 bytes with a known echo cannot pass unfiltered.
      (reject (concatenate '(vector (unsigned-byte 8)) (utf8 "PASS=secret")
                           (make-array 1 :element-type '(unsigned-byte 8) :initial-element 255))
              (obj "redactLines" (vector (obj "prefix" "PASS=")))
              '(("Content-Type" . "text/plain")) '("secret"))
      ;; Decimal lexemes are inspected without parsing to a numeric value.
      (let ((number (make-string 4096 :initial-element #\1)))
        (multiple-value-bind (fields bytes filtered) (filter-bytes (utf8 number))
          (assert (equal fields json-fields))
          (assert (not filtered))
          (assert (equal (text bytes) number)))
        (reject (utf8 (concatenate 'string number "1"))))
      ;; Root depth is zero: 256 nested arrays permit a scalar; 257 do not.
      (flet ((nested (depth)
               (concatenate 'string (make-string depth :initial-element #\[) "0"
                            (make-string depth :initial-element #\]))))
        (multiple-value-bind (fields bytes filtered) (filter-bytes (utf8 (nested 256)))
          (declare (ignore fields bytes))
          (assert (not filtered)))
        (reject (utf8 (nested 257))))
      ;; A known value that crosses a preserved line terminator cannot be clipped.
      (let* ((response (obj "redactLines" (vector (obj "prefix" "PASS="))))
             (body (utf8 (format nil "PASS=abc~%next")))
             (across (format nil "abc~%next")))
        (dolist (secrets (list (list across "abc") (list "abc" across)))
          (reject body response '(("Content-Type" . "text/plain")) secrets)))
      ;; Duplicate issued tokens count once; 65 distinct tokens exceed the limit.
      (let ((tokens (obj "issuedTokens" #(#("tokens")))))
        (multiple-value-bind (fields bytes filtered)
            (filter-bytes (utf8 (encode-json (obj "tokens" (make-array 65 :initial-element "same")))) tokens)
          (declare (ignore fields bytes))
          (assert filtered))
        (reject (utf8 (encode-json (obj "tokens" (coerce (loop for i below 65 collect
                                                            (format nil "fresh-~D" i)) 'vector)))) tokens)))))
