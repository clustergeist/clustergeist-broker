(in-package #:clustergeist-broker)

(defun filter-array-p (value)
  (and (vectorp value) (not (stringp value))))

(defun validate-filter (filter)
  "Validate exact JSON field paths. NULL visits one collection level."
  (definition-fields filter "requireJson" "requireJsonPrefixes" "drop")
  (let ((required (getv filter "requireJson")))
    (unless (member required '(t :false))
      (definition-array required 1 128)
      (loop for path across required do
        (require-definition (definition-string-p path 512))
        (handler-case (check-request "GET" path nil (utf8 ""))
          (broker-error () (fail "invalid-definition")))
        (require-definition (not (find #\? path)))))
    (multiple-value-bind (prefixes present) (gethash "requireJsonPrefixes" filter)
      (when present
        (require-definition (filter-array-p required))
        (definition-array prefixes 1 128)
        (loop for path across required do (require-definition (strict-path-p path)))
        (let ((seen (make-hash-table :test #'equal)))
          (loop for prefix across prefixes do
            (require-definition (and (definition-string-p prefix 512)
                                     (not (find #\? prefix))
                                     (strict-path-p prefix)
                                     (not (equal prefix "/"))))
            (let ((normalized (string-downcase (string-right-trim "/" prefix))))
              (require-definition (not (gethash normalized seen)))
              (setf (gethash normalized seen) t)))))))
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

(defun filter-json (source filter &key (limit +wire-body-limit+))
  "Redact selected JSON values without changing the surrounding source."
  (let ((spans nil)
        (marker "\"[REDACTED BY CLUSTERGEIST BROKER]\"")
        (count 0))
    (labels ((matches-prefix-p (selector path)
               (and (<= (length selector) (length path))
                    (loop for part across selector for actual in path
                          always (or (eq part :null) (equal part actual)))))
             (octets (start end)
               (loop for i from start below end
                     for code = (char-code (char source i))
                     sum (cond ((< code #x80) 1) ((< code #x800) 2)
                               ((< code #x10000) 3) (t 4)))))
      (decode-json source :reject-duplicates t :preserve-numbers t
                   :value-callback
                   (lambda (path start end)
                     (let ((selected nil) (covered nil))
                       (loop for selector across (getv filter "drop")
                             when (matches-prefix-p selector path) do
                               (if (= (length selector) (length path))
                                   (setf selected t)
                                   (setf covered t)))
                       (when (and selected (not covered))
                         ;; Each surviving span adds one marker, irrespective of
                         ;; the source and all other selectors.
                         (incf count)
                         (when (> (* count (length marker)) limit)
                           (fail "filter_failed"))
                         (push (cons start end) spans)))))
      (if (null spans)
          (values source nil)
          (let ((size (octets 0 (length source))))
            (dolist (span spans)
              (incf size (- (length marker) (octets (car span) (cdr span)))))
            (when (> size limit) (fail "filter_failed"))
            (values
             (with-output-to-string (out)
               (let ((position 0))
                 (dolist (span (sort spans #'< :key #'car))
                   (write-string source out :start position :end (car span))
                   (write-string marker out)
                   (setf position (cdr span)))
                 (write-string source out :start position)))
             t))))))
