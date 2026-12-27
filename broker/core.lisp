(defpackage #:clustergeist-broker
  (:use #:cl)
  (:export #:request #:broker-error #:broker-error-code))

(in-package #:clustergeist-broker)

(define-condition broker-error (error)
  ((code :initarg :code :reader broker-error-code))
  (:report (lambda (condition stream)
             (format stream "Broker: ~A" (broker-error-code condition)))))

(defun fail (code &rest arguments)
  (error 'broker-error :code (if arguments (apply #'format nil code arguments) code)))

(defun utf8 (string)
  (sb-ext:string-to-octets string :external-format :utf-8))

(defun text (bytes)
  (sb-ext:octets-to-string bytes :external-format :utf-8))

(defun split (delimiter string)
  (uiop:split-string string :separator (list delimiter)))

(defun obj (&rest pairs)
  (loop with object = (make-hash-table :test 'equal)
        for (key value) on pairs by #'cddr do (setf (gethash key object) value)
        finally (return object)))

(defun getv (object &rest keys)
  (dolist (key keys object)
    (setf object (and (hash-table-p object) (gethash key object)))))

(defun check-name (name)
  (flet ((alnum (c) (or (char<= #\a c #\z) (char<= #\0 c #\9))))
    (unless (and (stringp name) (<= 1 (length name) 64) (alnum (char name 0))
                 (every (lambda (c) (or (alnum c) (find c "_.-"))) name))
      (fail "invalid-profile")))
  name)
