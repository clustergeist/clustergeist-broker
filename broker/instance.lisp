(in-package #:clustergeist-broker)

;;; Session identity is the generation. All registry and session mutations happen
;;; under a short mutex. Authentication and API calls run outside it.
(defstruct registry
  (mutex (sb-thread:make-mutex))
  (sessions (obj)) (pending (obj)) (loads (obj))
  (serial 0) (epoch (random (ash 1 128) (sb-ext:seed-random-state t)))
  (login #'authenticate) (exchange #'https))

(defstruct session record deadline headers expiry renewal)
(defstruct renewal (queue (sb-thread:make-waitqueue)) error)
(defstruct pending ticket deadline)

(defmacro with-registry ((registry) &body body)
  `(sb-thread:with-mutex ((registry-mutex ,registry)) ,@body))

(defun renewable-p (session)
  (member (getv (session-record session) "service") '("luna" "trixd") :test #'equal))

(defun remaining (session)
  (let ((deadline (session-deadline session))
        (expiry (and (not (renewable-p session)) (session-expiry session))))
    (when (or deadline expiry)
      (min (if deadline (ceiling (- deadline (broker-boot-seconds))) most-positive-fixnum)
           (if expiry (- expiry (get-universal-time)) most-positive-fixnum)))))

(defun drop-session (registry name)
  (let ((session (gethash name (registry-sessions registry))))
    (when session
      (remhash name (registry-sessions registry))
      (when (session-renewal session)
        (sb-thread:condition-broadcast (renewal-queue (session-renewal session)))))))

(defun sweep (registry)
  (maphash (lambda (name job)
             (when (>= (broker-boot-seconds) (pending-deadline job))
               (remhash name (registry-pending registry))))
           (registry-pending registry))
  (maphash (lambda (name session)
             (when (<= (or (remaining session) 1) 0)
               (drop-session registry name)
               (format *error-output* "~&event=expired profile=~A~%" name)))
           (registry-sessions registry)))

(defun active-session (registry name &optional expected)
  (let ((current (gethash name (registry-sessions registry))))
    (unless (and current (or (not expected) (eq current expected))
                 (plusp (or (remaining current) 1)))
      (fail "locked"))
    current))

(defun call-with-capacity (registry origin function)
  ;; Count by origin, not by profile. Multiple accounts on one slow server
  ;; must not occupy every worker. Do not queue requests across an unlock.
  (let ((loads (registry-loads registry)))
    (with-registry (registry)
      (when (>= (gethash origin loads 0) 6) (fail "busy"))
      (incf (gethash origin loads 0)))
    (unwind-protect (funcall function)
      (with-registry (registry)
        (when (zerop (decf (gethash origin loads))) (remhash origin loads))))))

(defun session-headers-for-call (registry name session)
  "Share a renewal result, including failure, with its concurrent waiters."
  (let ((job (make-renewal)))
    (with-registry (registry)
      (loop
        (active-session registry name session)
        (when (and (session-headers session)
                   (or (null (session-expiry session))
                       (> (session-expiry session) (get-universal-time))))
          (return-from session-headers-for-call (session-headers session)))
        (let ((running (session-renewal session)))
          (unless running (setf (session-renewal session) job) (return))
          (sb-thread:condition-wait (renewal-queue running) (registry-mutex registry))
          (when (renewal-error running) (fail (renewal-error running))))))
    (let ((failure "unavailable") headers expiry)
      (unwind-protect
           (handler-case
               (progn
                 (multiple-value-setq (headers expiry)
                   (funcall (registry-login registry) (session-record session)))
                 (setf failure nil))
             (broker-error (e) (setf failure (broker-error-code e))))
        (with-registry (registry)
          (setf (session-renewal session) nil (renewal-error job) failure)
          (sb-thread:condition-broadcast (renewal-queue job))
          (active-session registry name session)
          (cond ((equal failure "auth_failed") (drop-session registry name))
                ((not failure)
                 (setf (session-headers session) headers (session-expiry session) expiry)))))
      (when failure (fail failure))
      headers)))
