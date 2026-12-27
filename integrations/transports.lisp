(defpackage #:clustergeist-integrations
  (:use #:cl)
  (:export #:make-slurm-transport #:make-luna-transport #:make-trixd-call
           #:filtered-response))

(in-package #:clustergeist-integrations)

(define-condition filtered-response (error) ()
  (:report (lambda (condition stream)
             (declare (ignore condition))
             (write-string "Incomplete broker response. Do not use it for replacement edits." stream))))

(defun exchange (send socket profile method target headers content)
  ;; These libraries have no filtered-p return slot. Fail before a partial
  ;; representation can be interpreted as a complete document by a caller.
  (multiple-value-bind (status fields bytes filtered-p)
      (funcall send socket profile (etypecase method
                                     (keyword (symbol-name method))
                                     (string method))
               target :headers headers
               :body (sb-ext:string-to-octets (or content "") :external-format :utf-8))
    (when filtered-p (error 'filtered-response))
    (values status fields bytes)))

(defun response-text (bytes)
  (sb-ext:octets-to-string bytes :external-format :utf-8))

(defclass response-stream (sb-gray:fundamental-binary-input-stream)
  ((bytes :initarg :bytes) (offset :initform 0)))

(defmethod stream-element-type ((stream response-stream)) '(unsigned-byte 8))

(defmethod sb-gray:stream-read-byte ((stream response-stream))
  (with-slots (bytes offset) stream
    (if (< offset (length bytes)) (prog1 (aref bytes offset) (incf offset)) :eof)))

(defmethod sb-gray:stream-read-sequence ((stream response-stream) sequence &optional (start 0) end)
  (with-slots (bytes offset) stream
    (let ((count (min (- (or end (length sequence)) start) (- (length bytes) offset))))
      (replace sequence bytes :start1 start :end1 (+ start count) :start2 offset)
      (incf offset count)
      (+ start count))))

(defun make-slurm-transport (socket profile &key (send #'clustergeist-broker:request))
  "Supply this transport with :BASE-URL \"https://broker.invalid\" and no auth options."
  (lambda (method url headers content connect-timeout read-timeout mode)
    (let ((prefix "https://broker.invalid"))
      (unless (uiop:string-prefix-p "https://broker.invalid/" url)
        (error "Unexpected Slurm client origin."))
      ;; One local exchange covers both upstream phases. Never resubmit it.
      (sb-ext:with-timeout (+ connect-timeout read-timeout)
        (multiple-value-bind (status fields bytes)
            (exchange send socket profile method (subseq url (length prefix)) headers content)
          (values (ecase mode
                    ((:model :raw) (response-text bytes))
                    (:stream (make-instance 'response-stream :bytes bytes)))
                  status fields))))))
