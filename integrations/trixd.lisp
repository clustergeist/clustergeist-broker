(in-package #:clustergeist-integrations)

(defun make-trixd-call (socket &key (send #'clustergeist-broker:request))
  "Return a callback for TRIXD:MAKE-BROKER-CLIENT. Only HTTP crosses the socket."
  (lambda (profile operation arguments)
    (flet ((transport (method path &key body token)
             (when token (error "Unexpected client authentication."))
             (multiple-value-bind (status fields bytes)
                 (exchange send socket profile method path
                           (when body '(("Content-Type" . "application/json"))) body)
               (declare (ignore fields))
               (values status (response-text bytes)))))
      ;; The broker callback receives arguments, not a prepared request. Use
      ;; the client's encoder and status handling without a standalone login.
      (let ((op (trixd::lookup operation))
            (client (trixd::%client :transport #'transport)))
        (multiple-value-bind (path body) (trixd::request-parts op arguments)
          (trixd::send-request client op path body))))))
