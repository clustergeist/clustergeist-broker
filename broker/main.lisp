(in-package #:clustergeist-broker)

(defun run-program-main (function)
  (sb-ext:exit
   :code
   (handler-case
       (progn
         (protect-broker-process)
         (dolist (signal (list sb-posix:sigint sb-posix:sigterm sb-posix:sighup sb-posix:sigquit
                               sb-posix:sigtstp sb-posix:sigttin sb-posix:sigttou))
           (sb-sys:enable-interrupt signal (lambda (number info context)
                                             (declare (ignore info context))
                                             (sb-ext:exit :code (+ 128 number)))))
         (funcall function (uiop:command-line-arguments))
         0)
     (broker-error (e) (format *error-output* "~A~%" (public-error e)) 1)
     (serious-condition () (write-line "Broker failure. Check service, configuration and permissions."
                                       *error-output*) 1))))

(defun broker-main ()
  (run-program-main
   (lambda (args)
     (cond ((equal args '("--help")) (write-line "Start clustergeist-broker.service with systemd."))
           (args (fail "unexpected-arguments"))
           (t (let* ((path (trusted-broker-path "/etc/clustergeist-broker/client-uid"))
                     (uid (parse-integer (uiop:read-file-string path))))
                (unless (zerop (sb-posix:stat-uid (sb-posix:lstat path))) (fail "unsafe-config"))
                (check-broker-uid uid)
                (call-with-server "/run/clustergeist-broker" uid 0 nil)))))))

(defun brokerctl-main ()
  (run-program-main
   (lambda (args)
     (unless (or (equal args '("--help")) (= 0 (sb-posix:getuid) (sb-posix:geteuid)))
       (fail "root-required"))
     (run-console args))))
