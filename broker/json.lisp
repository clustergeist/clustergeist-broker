;;; JSON and base64 codec from cl-luna-client 2.2 (GPL-3.0-or-later).
(in-package #:clustergeist-broker)


(defun json-space-p (c)
  (member c '(#\Space #\Tab #\Return #\Newline)))

(defun json-surrogate-p (c)
  (<= #xd800 (char-code c) #xdfff))

(defstruct (json-number (:constructor %make-json-number (lexeme)))
  (lexeme "" :type string :read-only t))

(defun decode-json (string &key reject-duplicates preserve-numbers value-callback)
  "Parse one JSON value. Keep integers exact and use doubles for decimals.
With REJECT-DUPLICATES, reject repeated object keys after decoding escapes.
With PRESERVE-NUMBERS, return validated numeric lexemes as JSON-NUMBER objects.
VALUE-CALLBACK, if supplied, receives the path and character bounds of each value.
Array elements are represented by zero-based integer indices in the path."
  (let ((i 0) (end (length string)))
    (labels ((bad (reason)
               (fail "Invalid JSON at character ~D: ~A" i reason))
             (peek () (when (< i end) (char string i)))
             (take () (prog1 (or (peek) (bad "unexpected end")) (incf i)))
             (accept (c) (when (eql c (peek)) (incf i)))
             (expect (c) (unless (accept c) (bad (format nil "expected ~C" c))))
             (space* () (loop while (json-space-p (peek)) do (incf i)))
             (literal (word value) (map nil #'expect word) value)
             (hex4 ()
               (loop with n = 0 repeat 4 for c = (take)
                     for digit = (and (< (char-code c) 128) (digit-char-p c 16))
                     do (setf n (+ (* 16 n) (or digit (bad "bad hex digit"))))
                     finally (return n)))
             (unicode ()
               (let ((hi (hex4)))
                 (cond ((<= #xd800 hi #xdbff)
                        (expect #\\) (expect #\u)
                        (let ((lo (hex4)))
                          (unless (<= #xdc00 lo #xdfff) (bad "bad surrogate pair"))
                          (code-char (+ #x10000 (ash (- hi #xd800) 10) (- lo #xdc00)))))
                       ((<= #xdc00 hi #xdfff) (bad "unpaired surrogate"))
                       (t (code-char hi)))))
             (escaped ()
               (let ((c (take)))
                 (case c
                   ((#\" #\\ #\/) c)
                   (#\b #\Backspace) (#\f #\Page) (#\n #\Newline)
                   (#\r #\Return) (#\t #\Tab) (#\u (unicode))
                   (otherwise (bad "unknown escape")))))
             (quoted ()
               (expect #\")
               (with-output-to-string (out)
                 (loop for c = (take) until (char= c #\") do
                   (when (or (< (char-code c) 32) (json-surrogate-p c))
                     (bad "invalid string character"))
                   (write-char (if (char= c #\\) (escaped) c) out))))
             (digits ()
               (let ((start i))
                 (loop while (and (peek) (char<= #\0 (peek) #\9)) do (incf i))
                 (when (= start i) (bad "expected digit"))
                 (when (> (- i start) 4096) (bad "number too long"))
                 (parse-integer string :start start :end i)))
             (number-lexeme ()
               (let ((start i))
                 (accept #\-)
                 (unless (accept #\0) (digits))
                 (when (accept #\.) (digits))
                 (when (or (accept #\e) (accept #\E))
                   (unless (accept #\-) (accept #\+))
                   (digits))
                 (%make-json-number (subseq string start i))))
             (number* ()
               (if preserve-numbers (number-lexeme)
                   (let* ((negative (accept #\-))
                          (n (if (accept #\0) 0 (digits)))
                          (scale 0) (realp nil))
                     (when (accept #\.)
                       (let* ((start i) (fraction (digits)))
                         (setf realp t scale (- start i)
                               n (+ (* n (expt 10 (- scale))) fraction))))
                     (when (or (accept #\e) (accept #\E))
                       (setf realp t)
                       (let ((sign (if (accept #\-) -1 (progn (accept #\+) 1))))
                         (incf scale (* sign (digits)))))
                     (when realp
                       ;; Bound exponentiation even for untrusted exponents.
                       (setf n (cond ((or (zerop n) (< scale -8600)) 0d0)
                                     ((> scale 308) (bad "float out of range"))
                                     (t (handler-case (float (* n (expt 10 scale)) 1d0)
                                          (floating-point-overflow () (bad "float out of range"))
                                          (floating-point-underflow () 0d0))))))
                     (if negative (- n) n))))
             (container (depth objectp path)
               (let ((close (if objectp #\} #\])) (result (when objectp (obj))) (index 0))
                 (take) (space*)
                 (unless (accept close)
                   (loop
                     (if objectp
                         (let ((key (quoted)))
                           (when (and reject-duplicates (nth-value 1 (gethash key result)))
                             (bad "duplicate object key"))
                           (space*) (expect #\:)
                           (setf (gethash key result) (value depth (cons key path))))
                         (push (value depth (prog1 (cons index path) (incf index))) result))
                     (space*)
                     (when (accept close) (return))
                     (expect #\,) (space*)))
                 (if objectp result (coerce (nreverse result) 'vector))))
             (value (depth path)
               (when (> depth 256) (bad "nesting limit exceeded"))
               (space*)
               (let* ((start i)
                      (result (case (peek)
                                (#\{ (container (1+ depth) t path))
                                (#\[ (container (1+ depth) nil path))
                                (#\" (quoted))
                                (#\t (literal "true" t)) (#\f (literal "false" :false))
                                (#\n (literal "null" :null))
                                (otherwise (number*)))))
                 (when value-callback (funcall value-callback (reverse path) start i))
                 result)))
      (prog1 (value 0 nil)
        (space*)
        (when (peek) (bad "trailing input"))))))

(defstruct (json-reply-event (:conc-name json-reply-event-))
  path kind start end content-start content-end decoded character-spans)

(defstruct (json-reply-scanner (:conc-name json-reply-scanner-))
  bytes (i 0) end event check charge abort (next-check 0))

(defun json-reply-fail (scanner status reason)
  (throw (json-reply-scanner-abort scanner) (list status reason)))

(defun json-reply-bad (scanner reason)
  (json-reply-fail scanner :not-json reason))

(defun json-reply-unsupported (scanner reason)
  (json-reply-fail scanner :inspection-failed reason))

(defun json-reply-charge (scanner delta)
  "Apply a signed live-allocation delta before its associated allocation."
  (let ((charge (json-reply-scanner-charge scanner)))
    (when charge
      (unless (funcall charge delta)
        ;; The shared balance may already include the rejected delta.
        (when (plusp delta) (funcall charge (- delta)))
        (json-reply-unsupported scanner :budget)))))

(defun json-reply-progress (scanner)
  (let ((check (json-reply-scanner-check scanner))
        (i (json-reply-scanner-i scanner)))
    (when (and check (>= i (json-reply-scanner-next-check scanner)))
      (funcall check)
      (setf (json-reply-scanner-next-check scanner) (+ i 4096)))))

(defun json-reply-peek (scanner)
  (when (< (json-reply-scanner-i scanner) (json-reply-scanner-end scanner))
    (aref (json-reply-scanner-bytes scanner) (json-reply-scanner-i scanner))))

(defun json-reply-take (scanner)
  (json-reply-progress scanner)
  (let ((byte (or (json-reply-peek scanner) (json-reply-bad scanner :truncated))))
    (incf (json-reply-scanner-i scanner))
    byte))

(defun json-reply-accept (scanner byte)
  (when (eql byte (json-reply-peek scanner))
    (incf (json-reply-scanner-i scanner))
    t))

(defun json-reply-expect (scanner byte)
  (unless (json-reply-accept scanner byte)
    (json-reply-bad scanner :expected-byte)))

(defun json-reply-space* (scanner)
  (loop while (member (json-reply-peek scanner) '(32 9 13 10)) do
    (json-reply-progress scanner)
    (incf (json-reply-scanner-i scanner))))

(defun json-reply-emit (scanner path kind start end
                        &optional decoded spans content-start content-end)
  (let* ((path-length (length path))
         (cost (+ 128 (* 16 path-length))))
    (json-reply-charge scanner cost)
    (unwind-protect
         (funcall (json-reply-scanner-event scanner)
                  (make-json-reply-event
                   :path (reverse path) :kind kind :start start :end end
                   :decoded decoded :character-spans spans
                   :content-start content-start :content-end content-end))
      (json-reply-charge scanner (- cost)))))

(defun json-reply-hex4 (scanner)
  (loop with value = 0 repeat 4
        for byte = (json-reply-take scanner)
        for digit = (and (< byte 128) (digit-char-p (code-char byte) 16))
        do (unless digit (json-reply-bad scanner :hex-escape))
           (setf value (+ (* 16 value) digit))
        finally (return value)))

(defun json-reply-escaped (scanner start)
  (let ((escape (json-reply-take scanner)))
    (case escape
      ((34 92 47) (values (code-char escape) start (json-reply-scanner-i scanner)))
      (98 (values #\Backspace start (json-reply-scanner-i scanner)))
      (102 (values #\Page start (json-reply-scanner-i scanner)))
      (110 (values #\Newline start (json-reply-scanner-i scanner)))
      (114 (values #\Return start (json-reply-scanner-i scanner)))
      (116 (values #\Tab start (json-reply-scanner-i scanner)))
      (117
       (let ((hi (json-reply-hex4 scanner)))
         (cond
           ((<= #xd800 hi #xdbff)
            (unless (and (json-reply-accept scanner 92)
                         (json-reply-accept scanner 117))
              (json-reply-unsupported scanner :surrogate))
            (let ((lo (json-reply-hex4 scanner)))
              (unless (<= #xdc00 lo #xdfff)
                (json-reply-unsupported scanner :surrogate))
              (values (code-char (+ #x10000 (ash (- hi #xd800) 10)
                                    (- lo #xdc00)))
                      start (json-reply-scanner-i scanner))))
           ((<= #xdc00 hi #xdfff) (json-reply-unsupported scanner :surrogate))
           (t (values (code-char hi) start (json-reply-scanner-i scanner))))))
      (otherwise (json-reply-bad scanner :escape)))))

(defun json-reply-utf8-character (scanner first start)
  (multiple-value-bind (count minimum code)
      (cond ((<= #xc2 first #xdf) (values 2 #x80 (logand first #x1f)))
            ((<= #xe0 first #xef) (values 3 #x800 (logand first #x0f)))
            ((<= #xf0 first #xf4) (values 4 #x10000 (logand first #x07)))
            (t (json-reply-unsupported scanner :utf8)))
    (loop repeat (1- count)
          for byte = (if (< (json-reply-scanner-i scanner)
                            (json-reply-scanner-end scanner))
                         (aref (json-reply-scanner-bytes scanner)
                               (json-reply-scanner-i scanner))
                         (json-reply-unsupported scanner :utf8))
          do (unless (= (logand byte #xc0) #x80)
               (json-reply-unsupported scanner :utf8))
             (json-reply-progress scanner)
             (incf (json-reply-scanner-i scanner))
             (setf code (+ (ash code 6) (logand byte #x3f))))
    (when (or (< code minimum) (> code #x10ffff) (<= #xd800 code #xdfff))
      (json-reply-unsupported scanner :utf8))
    (values (code-char code) start (json-reply-scanner-i scanner))))

(defconstant +json-reply-checkpoint-interval+ 256)
(defconstant +json-reply-builder-cost+ 128)
(defconstant +json-reply-span-cost+ 128)

(defstruct (json-reply-spans (:conc-name json-reply-spans-))
  bytes content-start content-end checkpoints (length 0))

(defstruct (json-reply-builder (:conc-name json-reply-builder-))
  (decoded (make-array 0 :element-type 'base-char :adjustable t :fill-pointer 0))
  (checkpoints (make-array 0 :adjustable t :fill-pointer 0))
  (widep nil) (live 0))

(defun json-reply-grow (builder scanner buffer needed element-size)
  "Grow one builder buffer with rollback-safe shared live accounting."
  (let ((old (array-dimension buffer 0)))
    (when (< old needed)
      (let* ((new (max needed 16 (* 2 old)))
             (new-cost (* element-size new))
             (old-cost (* element-size old)))
        (json-reply-charge scanner new-cost)
        (incf (json-reply-builder-live builder) new-cost)
        (let ((grown (adjust-array buffer new :fill-pointer (fill-pointer buffer))))
          (json-reply-charge scanner (- old-cost))
          (decf (json-reply-builder-live builder) old-cost)
          grown)))))

(defun json-reply-promote (builder scanner)
  (unless (json-reply-builder-widep builder)
    (let* ((old (json-reply-builder-decoded builder))
           (capacity (array-dimension old 0))
           (new-cost (* 4 capacity)))
      (json-reply-charge scanner new-cost)
      (incf (json-reply-builder-live builder) new-cost)
      (let ((new (make-array capacity :element-type 'character
                             :adjustable t :fill-pointer (fill-pointer old))))
        (replace new old)
        (setf (json-reply-builder-decoded builder) new
              (json-reply-builder-widep builder) t)
        (json-reply-charge scanner (- capacity))
        (decf (json-reply-builder-live builder) capacity)))))

(defun json-reply-append-character (builder scanner character)
  (when (> (char-code character) 127) (json-reply-promote builder scanner))
  (let ((decoded (json-reply-builder-decoded builder)))
    (when (= (fill-pointer decoded) (array-dimension decoded 0))
      (setf decoded
            (json-reply-grow builder scanner decoded (1+ (length decoded))
                             (if (json-reply-builder-widep builder) 4 1))
            (json-reply-builder-decoded builder) decoded))
    (vector-push character decoded)))

(defun json-reply-add-checkpoint (builder scanner raw-offset)
  (let ((points (json-reply-builder-checkpoints builder)))
    (when (= (fill-pointer points) (array-dimension points 0))
      (setf points (json-reply-grow builder scanner points (1+ (length points)) 8)
            (json-reply-builder-checkpoints builder) points))
    (vector-push raw-offset points)))

(defun json-reply-string (scanner mapping-p)
  "Return decoded characters, lazy spans, content bounds and current live cost."
  (json-reply-expect scanner 34)
  (let* ((content-start (json-reply-scanner-i scanner))
         (builder (make-json-reply-builder))
         (complete nil)
         (index 0))
    (json-reply-charge scanner +json-reply-builder-cost+)
    (incf (json-reply-builder-live builder) +json-reply-builder-cost+)
    (unwind-protect
         (loop
           (let* ((start (json-reply-scanner-i scanner))
                  (byte (json-reply-take scanner)))
             (when (= byte 34)
               (let ((end (1- (json-reply-scanner-i scanner)))
                     (spans nil))
                 (when mapping-p
                   (json-reply-charge scanner +json-reply-span-cost+)
                   (incf (json-reply-builder-live builder) +json-reply-span-cost+)
                   (setf spans
                         (make-json-reply-spans
                          :bytes (json-reply-scanner-bytes scanner)
                          :content-start content-start :content-end end
                          :checkpoints (json-reply-builder-checkpoints builder)
                          :length index)))
                 (setf complete t)
                 (return (values (json-reply-builder-decoded builder) spans
                                 content-start end (json-reply-builder-live builder)))))
             (when (< byte 32) (json-reply-bad scanner :control-character))
             (when (and mapping-p
                        (zerop (mod index +json-reply-checkpoint-interval+)))
               (json-reply-add-checkpoint builder scanner start))
             (multiple-value-bind (character span-start span-end)
                 (cond ((= byte 92) (json-reply-escaped scanner start))
                       ((< byte 128)
                        (values (code-char byte) start (json-reply-scanner-i scanner)))
                       (t (json-reply-utf8-character scanner byte start)))
               (declare (ignore span-start span-end))
               (json-reply-append-character builder scanner character))
             (incf index)))
      (unless complete
        (json-reply-charge scanner (- (json-reply-builder-live builder)))))))

(defun json-reply-raw-character (spans position)
  "Decode one already validated source character and return char, next raw offset."
  (let* ((bytes (json-reply-spans-bytes spans))
         (byte (aref bytes position)))
    (incf position)
    (cond
      ((/= byte 92)
       (if (< byte 128)
           (values (code-char byte) position)
           (let ((code (cond ((<= #xc2 byte #xdf) (logand byte #x1f))
                             ((<= #xe0 byte #xef) (logand byte #x0f))
                             (t (logand byte #x07))))
                 (count (cond ((<= #xc2 byte #xdf) 1)
                              ((<= #xe0 byte #xef) 2)
                              (t 3))))
             (loop repeat count do
               (setf code (+ (ash code 6) (logand (aref bytes position) #x3f)))
               (incf position))
             (values (code-char code) position))))
      (t
       (let ((escape (aref bytes position)))
         (incf position)
         (case escape
           ((34 92 47) (values (code-char escape) position))
           (98 (values #\Backspace position))
           (102 (values #\Page position))
           (110 (values #\Newline position))
           (114 (values #\Return position))
           (116 (values #\Tab position))
           (117
            (flet ((hex4 ()
                     (loop with value = 0 repeat 4
                           for digit = (digit-char-p (code-char (aref bytes position)) 16)
                           do (incf position)
                              (setf value (+ (* 16 value) digit))
                           finally (return value))))
              (let ((hi (hex4)))
                (if (<= #xd800 hi #xdbff)
                    (progn
                      (incf position 2)
                      (let ((lo (hex4)))
                        (values (code-char (+ #x10000 (ash (- hi #xd800) 10)
                                              (- lo #xdc00)))
                                position)))
                      (values (code-char hi) position)))))))))))

(defun json-reply-character-span (spans index)
  "Return the raw half-open span of decoded character INDEX as two values.
Indexes may be queried in any order; each lookup crosses at most one checkpoint block."
  (unless (< -1 index (json-reply-spans-length spans))
    (error "Decoded character index ~D is out of bounds" index))
  (let* ((checkpoint (floor index +json-reply-checkpoint-interval+))
         (position (aref (json-reply-spans-checkpoints spans) checkpoint))
         (current (* checkpoint +json-reply-checkpoint-interval+)))
    (loop while (< current index) do
      (multiple-value-bind (character next) (json-reply-raw-character spans position)
        (declare (ignore character))
        (setf position next)
        (incf current)))
    (values position (nth-value 1 (json-reply-raw-character spans position)))))

(defun map-json-reply-characters (spans function)
  "Call FUNCTION with decoded CHARACTER, raw START and raw END in source order."
  (let ((position (json-reply-spans-content-start spans)))
    (dotimes (index (json-reply-spans-length spans))
      (multiple-value-bind (character next) (json-reply-raw-character spans position)
        (funcall function character position next)
        (setf position next))))
  nil)

(defun json-reply-digits (scanner)
  (let ((start (json-reply-scanner-i scanner)))
    (loop while (and (json-reply-peek scanner)
                     (<= 48 (json-reply-peek scanner) 57))
          do (json-reply-progress scanner)
             (incf (json-reply-scanner-i scanner)))
    (when (= start (json-reply-scanner-i scanner))
      (json-reply-bad scanner :expected-digit))
    (when (> (- (json-reply-scanner-i scanner) start) 4096)
      (json-reply-unsupported scanner :digits))))

(defun json-reply-number (scanner)
  (json-reply-accept scanner 45)
  (unless (json-reply-accept scanner 48) (json-reply-digits scanner))
  (when (json-reply-accept scanner 46) (json-reply-digits scanner))
  (when (or (json-reply-accept scanner 101) (json-reply-accept scanner 69))
    (unless (json-reply-accept scanner 45) (json-reply-accept scanner 43))
    (json-reply-digits scanner)))

(defun json-reply-literal (scanner word)
  (loop for character across word do
    (json-reply-expect scanner (char-code character))))

(defun json-reply-container (scanner depth objectp path)
  (let ((close (if objectp 125 93)) (index 0))
    (json-reply-take scanner)
    (json-reply-space* scanner)
    (unless (json-reply-accept scanner close)
      (loop
        (if objectp
            (multiple-value-bind (key spans content-start content-end key-cost)
                (json-reply-string scanner nil)
              (declare (ignore spans content-start content-end))
              (unwind-protect
                   (progn
                     (json-reply-space* scanner)
                     (json-reply-expect scanner 58)
                     (json-reply-charge scanner 16)
                     (let ((child-path (cons key path)))
                       (unwind-protect (json-reply-value scanner depth child-path)
                         (json-reply-charge scanner -16))))
                (json-reply-charge scanner (- key-cost))))
            (progn
              (json-reply-charge scanner 16)
              (let ((child-path (cons index path)))
                (incf index)
                (unwind-protect (json-reply-value scanner depth child-path)
                  (json-reply-charge scanner -16)))))
        (json-reply-space* scanner)
        (when (json-reply-accept scanner close) (return))
        (json-reply-expect scanner 44)
        (json-reply-space* scanner)))))

(defun json-reply-value (scanner depth path)
  (when (> depth 256) (json-reply-unsupported scanner :depth))
  (json-reply-space* scanner)
  (let ((start (json-reply-scanner-i scanner)))
    (case (json-reply-peek scanner)
      (123 (json-reply-container scanner (1+ depth) t path)
           (json-reply-emit scanner path :object start (json-reply-scanner-i scanner)))
      (91 (json-reply-container scanner (1+ depth) nil path)
          (json-reply-emit scanner path :array start (json-reply-scanner-i scanner)))
      (34
       (multiple-value-bind (decoded spans content-start content-end live)
           (json-reply-string scanner t)
         (unwind-protect
              (json-reply-emit scanner path :string start (json-reply-scanner-i scanner)
                               decoded spans content-start content-end)
           (json-reply-charge scanner (- live)))))
      (116 (json-reply-literal scanner "true")
           (json-reply-emit scanner path :true start (json-reply-scanner-i scanner)))
      (102 (json-reply-literal scanner "false")
           (json-reply-emit scanner path :false start (json-reply-scanner-i scanner)))
      (110 (json-reply-literal scanner "null")
           (json-reply-emit scanner path :null start (json-reply-scanner-i scanner)))
      (otherwise
       (unless (json-reply-peek scanner) (json-reply-bad scanner :truncated))
       (json-reply-number scanner)
       (json-reply-emit scanner path :number start (json-reply-scanner-i scanner))))))

(defun scan-json-reply (bytes event-function &key check charge)
  "Scan one complete JSON reply without constructing a document tree.
Return :JSON, :NOT-JSON or :INSPECTION-FAILED and a fixed reason keyword.
String events carry decoded characters and their original octet boundaries.
CHARGE receives signed auxiliary live-memory deltas and may reject growth."
  (if (not (and (typep bytes '(vector (unsigned-byte 8)))
                (functionp event-function)
                (or (null check) (functionp check))
                (or (null charge) (functionp charge))))
      (values :inspection-failed :input)
      (let* ((abort (gensym "JSON-REPLY-"))
             (scanner (make-json-reply-scanner
                       :bytes bytes :end (length bytes) :event event-function
                       :check check :charge charge :abort abort)))
        (values-list
         (catch abort
           (when check (funcall check))
           (when (and (>= (length bytes) 3)
                      (= (aref bytes 0) #xef) (= (aref bytes 1) #xbb)
                      (= (aref bytes 2) #xbf))
             (setf (json-reply-scanner-i scanner) 3))
           (json-reply-value scanner 0 nil)
           (json-reply-space* scanner)
           (when (json-reply-peek scanner) (json-reply-bad scanner :trailing-input))
           (when check (funcall check))
           (list :json nil))))))

(defun json-write-string (string out)
  (write-char #\" out)
  (loop for c across string do
    (case c
      ((#\" #\\) (write-char #\\ out) (write-char c out))
      (#\Newline (write-string "\\n" out)) (#\Return (write-string "\\r" out))
      (#\Tab (write-string "\\t" out)) (#\Backspace (write-string "\\b" out))
      (#\Page (write-string "\\f" out))
      (otherwise
       (cond ((< (char-code c) 32) (format out "\\u~4,'0X" (char-code c)))
             ((json-surrogate-p c) (fail "Unpaired surrogate in JSON string"))
             (t (write-char c out))))))
  (write-char #\" out))

(defun encode-json (value &key pretty canonical)
  "Serialize JSON, optionally indenting containers or sorting object keys."
  (with-output-to-string (out)
    (labels ((indent (depth)
               (when pretty
                 (terpri out)
                 (dotimes (n (* 2 depth)) (write-char #\Space out))))
             (container (x depth objectp)
               (write-char (if objectp #\{ #\[) out)
               (let ((first t))
                 (flet ((separator ()
                          (unless first (write-char #\, out))
                          (setf first nil)
                          (indent (1+ depth))))
                   (flet ((field (key val)
                            (unless (stringp key) (fail "Expected string JSON key"))
                            (separator)
                            (json-write-string key out)
                            (write-string (if pretty ": " ":") out)
                            (emit val (1+ depth))))
                     (cond ((not objectp)
                            (loop for val across x do (separator) (emit val (1+ depth))))
                           (canonical
                            (dolist (key (sort (loop for k being the hash-keys of x collect k) #'string<))
                              (field key (gethash key x))))
                           (t (maphash #'field x)))))
                 (unless first (indent depth)))
               (write-char (if objectp #\} #\]) out))
             (emit (x depth)
               (when (> depth 256) (fail "JSON nesting limit exceeded"))
               (typecase x
                 ((eql t) (write-string "true" out))
                 ((eql :false) (write-string "false" out))
                 ((eql :null) (write-string "null" out))
                  (json-number
                   (let* ((lexeme (json-number-lexeme x))
                          (checked (handler-case (decode-json lexeme :preserve-numbers t)
                                     (error () nil))))
                     (unless (and (json-number-p checked) (string= lexeme (json-number-lexeme checked)))
                       (fail "Invalid preserved JSON number"))
                     (write-string lexeme out)))
                 (integer (format out "~D" x))
                 (float
                  (when (or (sb-ext:float-infinity-p x) (sb-ext:float-nan-p x))
                    (fail "Non-finite JSON number"))
                  (with-standard-io-syntax
                    (let ((*read-default-float-format* (type-of (float 1 x)))
                          (*print-readably* nil))
                      (write-string (princ-to-string x) out))))
                 (string (json-write-string x out))
                 (vector (container x depth nil))
                 (hash-table (container x depth t))
                 (otherwise (fail "Unsupported JSON type: ~S" (type-of x))))))
      (emit value 0))))

(defparameter *json-base64-alphabet*
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

(defun encode-base64 (input)
  "Encode a byte vector or UTF-8 text using padded RFC 4648 base64."
  (let* ((bytes (if (stringp input) (sb-ext:string-to-octets input :external-format :utf-8) input))
         (size (length bytes))
         (result (make-string (* 4 (ceiling size 3)) :initial-element #\=)))
    (loop for i from 0 below size by 3 for j from 0 by 4
          for count = (min 3 (- size i))
          for bits = (loop with word = 0 for k below count
                           for byte = (aref bytes (+ i k))
                           do (unless (typep byte '(unsigned-byte 8)) (fail "Expected octet"))
                              (setf (ldb (byte 8 (- 16 (* 8 k))) word) byte)
                           finally (return word))
          do (loop for k from 0 to count
                   for sextet = (ldb (byte 6 (- 18 (* 6 k))) bits)
                   do (setf (char result (+ j k)) (char *json-base64-alphabet* sextet))))
    result))

(defun decode-base64 (string)
  "Decode padded base64 into octets. Allow ASCII whitespace between characters."
  (let* ((data (remove-if #'json-space-p string))
         (size (length data))
         (end (or (position #\= data) size))
         (padding (- size end)))
    (unless (and (zerop (mod size 4)) (<= padding 2)
                 (loop for i from end below size always (char= (char data i) #\=)))
      (fail "Invalid base64 padding"))
    (let ((bytes (make-array (- (* 3 (floor size 4)) padding) :element-type '(unsigned-byte 8)))
          (bits 0) (count 0) (j 0))
      (loop for i below end
            for sextet = (position (char data i) *json-base64-alphabet*) do
              (unless sextet (fail "Invalid base64 character"))
              (setf bits (logior (ash bits 6) sextet))
              (incf count 6)
              (when (>= count 8)
                (decf count 8)
                (setf (aref bytes j) (ash bits (- count))
                      bits (ldb (byte count 0) bits))
                (incf j)))
      (unless (zerop bits) (fail "Nonzero base64 padding bits"))
      bytes)))