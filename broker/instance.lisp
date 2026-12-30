(in-package #:clustergeist-broker)

;;; All registry and session mutations happen under the registry mutex.
(defstruct registry
  (mutex (sb-thread:make-mutex))
  (sessions (obj)) (operations (obj)) (loads (obj))
  (serial 0) (epoch (random (ash 1 128) (sb-ext:seed-random-state t)))
  (login #'authenticate) (exchange #'https))

(defstruct session record definition (identity nil :read-only t) deadline headers expiry bare-token renewal)
(defstruct renewal (queue (sb-thread:make-waitqueue)) error)
(defstruct operation name authorization deadline claimed cancelled batch)
(defconstant +operation-limit+ 128)
(defconstant +authorization-lifetime+ 180)

(defmacro with-registry ((registry) &body body)
  `(sb-thread:with-mutex ((registry-mutex ,registry)) ,@body))

(defun renewable-p (session)
  (equal (definition-kind (session-definition session)) "password-login"))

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
  (let ((active-batches (make-hash-table :test 'eq)))
    (maphash (lambda (authorization operation)
               (declare (ignore authorization))
               (when (and (operation-batch operation) (operation-claimed operation)
                          (not (operation-cancelled operation)))
                 (setf (gethash (operation-batch operation) active-batches) t)))
             (registry-operations registry))
    (maphash (lambda (authorization operation)
               (when (and (not (operation-claimed operation))
                          (not (gethash (operation-batch operation) active-batches))
                          (>= (broker-boot-seconds) (operation-deadline operation)))
                 (remhash authorization (registry-operations registry))))
             (registry-operations registry)))
  (maphash (lambda (name session)
             (when (<= (or (remaining session) 1) 0)
               (drop-session registry name)
               (format *error-output* "~&event=expired profile=~A~%" name)))
           (registry-sessions registry)))

(defun active-session (registry name &optional expected)
  (let ((current (gethash name (registry-sessions registry))))
    ;; Sessions are never reused. Object identity also pins the immutable unlock ID.
    (unless (and current (session-identity current) (or (not expected) (eq current expected))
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
          (return-from session-headers-for-call
            (values (session-headers session) (session-bare-token session))))
        (let ((running (session-renewal session)))
          (unless running (setf (session-renewal session) job) (return))
          (sb-thread:condition-wait (renewal-queue running) (registry-mutex registry))
          (when (renewal-error running) (fail (renewal-error running))))))
    (let ((failure "unavailable") headers expiry bare-token)
      (unwind-protect
           (handler-case
               (progn
                 (multiple-value-setq (headers expiry bare-token)
                   (funcall (registry-login registry) (session-record session)
                            (session-definition session)))
                 (setf failure nil))
             (broker-error (e) (setf failure (broker-error-code e))))
        (with-registry (registry)
          (setf (session-renewal session) nil (renewal-error job) failure)
          (sb-thread:condition-broadcast (renewal-queue job))
          (active-session registry name session)
          (cond ((equal failure "auth_failed") (drop-session registry name))
                ((not failure)
                 (setf (session-headers session) headers (session-expiry session) expiry
                       (session-bare-token session) bare-token)))))
      (when failure (fail failure))
      (values headers bare-token))))
