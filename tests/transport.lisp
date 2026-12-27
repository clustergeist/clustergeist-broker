(in-package #:clustergeist-broker)

(defun test-transport ()
  (let ((empty (utf8 "")))
    (flet ((reject (function &rest args)
             (assert (handler-case (progn (apply function args) nil)
                       (broker-error () t))))
           (lines (&rest strings)
             (utf8 (format nil "~{~A~}" (loop for string in strings
                        append (list string #\Return #\Newline))))))
      (dolist (origin '("https://local" "https://api-a.example:8443" "https://127.0.0.1"
                        "https://[::1]:443"))
        (assert (equal origin (check-origin origin))))
      (dolist (origin '("http://host" "https://" "https://user@host" "https://host/"
                        "https://a.b?" "https://a#" "https://a.b:0" "https://a.b:65536"
                        "https://[::1]extra" "https://host:4@other" "https://a..b"
                        "https://127.1" "https://0x7f000001" "https://127.00.0.1"))
        (reject #'check-origin origin))
      (assert (check-request "CUSTOM" "/new%2F?x=2&x=1" '(("If-Match" . "\"tag\"")
                                                          ("X-A" . "1") ("X-A" . "2"))
                             (utf8 "body")))
      (dolist (method '("" "GET /" "TRACE" "track" "CONNECT"))
        (reject #'check-request method "/" nil empty))
      (dolist (target (list "" "https://other" "//other" "/\\other" "/path#frag" "/has space"
                            (format nil "/~%")))
        (reject #'check-request "GET" target nil empty))
      (dolist (name '("Authorization" "Proxy-Authorization" "COOKIE" "X-access-tokens"
                      "X_SLURM_USER_TOKEN" "X-Slurm-User-Name" "X-Api-Key" "X-Auth-Token"
                      "Host" ":authority" "Content-Length" "Transfer-Encoding" "Connection"
                      "Expect" "Range" "Accept-Encoding" "A B"))
        (reject #'check-request "GET" "/" (list (cons name "x")) empty))
      (reject #'check-request "GET" "/" (list (cons "X-Test" (format nil "a~%b"))) empty)
      (reject #'check-request "GET" "/" (make-list 129 :initial-element '("X" . "1")) empty)
      (reject #'check-http-fields (list (cons "Authorization" (format nil "a~%b"))) t)
      ;; Simulate curl --include with informational headers, binary payload
      ;; and its trailing --write-out byte count.
      (let ((binary (make-array 3 :element-type '(unsigned-byte 8) :initial-contents '(0 10 255))))
        (multiple-value-bind (status fields body)
            (parse-curl-response
             (concatenate '(vector (unsigned-byte 8))
                          (lines "HTTP/1.1 103 Early Hints" "X-Ignore: y" ""
                                 "HTTP/1.1 403 Denied" "Connection: close, X-Private"
                                 "X-Private: abc" "Content-Length: 3" "X: one" "X: two" "")
                          binary #(10 51)))
          (assert (= 403 status))
          (assert (equal fields '(("X" . "one") ("X" . "two"))))
          (assert (equalp body binary))))
      (dolist (header '("Content-Encoding: gzip" "Content-Range: bytes 0-20/21"
                        "Transfer-Encoding: deflate" "Bad header: yes"))
        (reject #'parse-curl-response
                (concatenate '(vector (unsigned-byte 8))
                             (lines "HTTP/1.1 200 OK" header "") #(10 48))))
      (reject #'parse-curl-response
              (concatenate '(vector (unsigned-byte 8)) (lines "HTTP/1.1 200 OK" "") #(10 49)))
      (reject #'parse-curl-response
              (concatenate '(vector (unsigned-byte 8)) (lines "HTTP/1.1 206 Partial" "") #(10 48)))))
  t)
