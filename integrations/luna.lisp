(in-package #:clustergeist-integrations)

(defun luna-headers (request)
  (let* ((table (luna:request-headers request))
         (headers (when table
                    (loop for name being the hash-keys in table using (hash-value value)
                          collect (cons name value)))))
    (when (and (luna:request-body request)
               (not (assoc "Content-Type" headers :test #'string-equal)))
      (push '("Content-Type" . "application/json") headers))
    headers))

(defun make-luna-transport (socket profile &key (send #'clustergeist-broker:request))
  "Return a unary transport for LUNA:MAKE-CLIENT. Partial documents signal FILTERED-RESPONSE."
  (lambda (request)
    (let ((body (luna:request-body request)))
      (sb-ext:with-timeout (luna::request-timeout request)
        (multiple-value-bind (status fields bytes)
            (exchange send socket profile (luna:request-method request)
                      (luna::http-url "" request) (luna-headers request)
                      (when body (luna:encode-json body)))
          (let ((headers (luna:obj)))
            (loop for (name . value) in fields do (setf (gethash name headers) value))
            (luna::make-response :status status :headers headers
                                 :body (when (plusp (length bytes))
                                         (luna:decode-json (response-text bytes))))))))))
