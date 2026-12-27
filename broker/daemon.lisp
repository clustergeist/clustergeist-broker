(in-package #:clustergeist-broker)

;;; Each listener has its own bounded set of workers. A stalled API exchange
;;; cannot occupy a control worker or block the expiry sweep.
(defun connection-loop (socket uid registry control stopping-p)
  (let ((fd (sb-bsd-sockets:socket-file-descriptor socket))
        (limit (if control 6 24)) (workers nil))
    (loop until (funcall stopping-p) do
      (when (sb-sys:wait-until-fd-usable fd :input 0.1 nil)
        (let* ((peer (broker-close-on-exec (sb-bsd-sockets:socket-accept socket)))
               (id (with-registry (registry) (incf (registry-serial registry)))))
          (setf workers (delete-if-not #'sb-thread:thread-alive-p workers))
          (if (< (length workers) limit)
              (push (sb-thread:make-thread
                     (lambda ()
                       (unwind-protect
                            (handler-case (serve-peer registry peer uid control id)
                              (serious-condition ()
                                (format *error-output* "~&id=~D result=connection-error~%" id)))
                         (sb-bsd-sockets:socket-close peer :abort t)))
                     :name (if control "control" "request"))
                    workers)
              (unwind-protect
                   (ignore-errors
                     (sb-sys:with-deadline (:seconds 0.1)
                       (let ((stream (sb-bsd-sockets:socket-make-stream
                                      peer :output t :element-type '(unsigned-byte 8))))
                         (write-frame stream (obj "error" "busy") nil))))
                (sb-bsd-sockets:socket-close peer :abort t))))))
    (dolist (worker workers) (sb-thread:join-thread worker :timeout 0.1 :default nil))))

(defun run-listeners (data control client-uid control-uid thunk)
  (let ((registry (make-registry)) (stop (sb-thread:make-semaphore)) threads)
    (flet ((stopping-p () (plusp (sb-thread:semaphore-count stop))))
      (unwind-protect
           (progn
             (dolist (settings (list (list control control-uid t) (list data client-uid nil)))
               (destructuring-bind (listener uid administrative) settings
                 (push (sb-thread:make-thread
                        (lambda () (connection-loop listener uid registry administrative #'stopping-p))
                        :name "listener") threads)))
             (push (sb-thread:make-thread
                    (lambda ()
                      (loop until (stopping-p) do
                        (with-registry (registry) (sweep registry))
                        (sleep 0.25))) :name "expiry") threads)
             (if thunk (funcall thunk)
                 (loop while (every #'sb-thread:thread-alive-p threads) do (sleep 1)
                       finally (fail "listener-stopped"))))
        (sb-thread:signal-semaphore stop)
        (with-registry (registry) (lock-profiles registry nil))
        (dolist (thread threads) (sb-thread:join-thread thread :default nil))))))

(defun call-with-server (directory client-uid control-uid thunk)
  (call-with-broker-socket
   (concatenate 'string directory "/control.sock")
   (lambda (control)
     (call-with-broker-socket
      (concatenate 'string directory "/broker.sock")
      (lambda (data) (run-listeners data control client-uid control-uid thunk))))
   :mode #o600))
