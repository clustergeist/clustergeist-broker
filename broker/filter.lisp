(in-package #:clustergeist-broker)

(defun filter-array-p (value)
  (and (vectorp value) (not (stringp value))))

(defun validate-filter (filter)
  "Validate exact JSON field paths. NULL visits one collection level."
  (definition-fields filter "requireJson" "drop")
  (let ((required (getv filter "requireJson")))
    (unless (member required '(t :false))
      (definition-array required 1 128)
      (loop for path across required do
        (require-definition (definition-string-p path 512))
        (handler-case (check-request "GET" path nil (utf8 ""))
          (broker-error () (fail "invalid-definition")))
        (require-definition (not (find #\? path))))))
  (let ((paths (getv filter "drop")))
    (definition-array paths 0 128)
    (when (eq :false (getv filter "requireJson"))
      (require-definition (zerop (length paths))))
    (loop for path across paths do
      (definition-array path 1 32)
      (loop for part across path for index from 0 do
        (require-definition
         (or (and (stringp part) (<= (length (utf8 part)) 128))
             (and (eq part :null) (< index (1- (length path)))))))))
  filter)

(defun filter-document (document filter)
  "Remove fields addressed by FILTER. Return true if changed."
  (let ((changed nil))
    (labels ((walk (node path index)
               (let ((part (aref path index))
                     (last (= index (1- (length path)))))
                 (cond ((eq part :null)
                        (cond ((hash-table-p node)
                               (maphash (lambda (key value)
                                          (declare (ignore key))
                                          (walk value path (1+ index))) node))
                              ((filter-array-p node)
                               (loop for value across node do (walk value path (1+ index))))))
                       ((hash-table-p node)
                        (multiple-value-bind (value present) (gethash part node)
                          (when present
                            (if last
                                (progn (remhash part node) (setf changed t))
                                (walk value path (1+ index))))))))))
      (loop for path across (getv filter "drop") do (walk document path 0)))
    changed))
