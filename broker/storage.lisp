(in-package #:clustergeist-broker)

;; Only brokerctl opens the registry. A profile directory is the publication
;; unit: either both files are visible under NAME, or neither is.
(defparameter *credential-root* "/etc/clustergeist-broker/credentials")
(defconstant +record-limit+ +wire-metadata-limit+)
(defconstant +encrypted-limit+ (* 2 +record-limit+))
(defconstant +authorization-limit+ 96)

(defun profile-directory (name)
  (format nil "~A/~A" *credential-root* (check-name name)))

(defun profile-file (name extension &optional (dir (profile-directory name)))
  (format nil "~A/~A.~A" dir (check-name name) extension))

(defun check-private-directory (path)
  (trusted-broker-path path :directory t)
  (let* ((stat (sb-posix:lstat path)) (mode (sb-posix:stat-mode stat)))
    (unless (and (sb-posix:s-isdir mode) (= #o700 (logand mode #o7777))
                 (= (sb-posix:geteuid) (sb-posix:stat-uid stat)))
      (fail "unsafe-directory"))))

(defun checked-profile-file (name extension)
  (let* ((path (trusted-broker-path (profile-file name extension)))
         (stat (sb-posix:lstat path)))
    (unless (and (= #o600 (logand #o7777 (sb-posix:stat-mode stat)))
                 (= (sb-posix:geteuid) (sb-posix:stat-uid stat))
                 (= 1 (sb-posix:stat-nlink stat))
                 (<= 1 (sb-posix:stat-size stat)
                     (if (equal extension "age") +encrypted-limit+ +record-limit+)))
      (fail "unsafe-record"))
    path))

(defun profile-names ()
  (check-private-directory *credential-root*)
  (let ((directory (sb-posix:opendir *credential-root*)))
    (unwind-protect
         (sort (loop for entry = (sb-posix:readdir directory)
                     until (sb-alien:null-alien entry)
                     for name = (sb-posix:dirent-name entry)
                     unless (char= #\. (char name 0)) collect (check-name name))
               #'string<)
      (sb-posix:closedir directory))))

(defun sync-directory (path)
  (let ((fd (sb-posix:open path (logior sb-posix:o-directory sb-posix:o-nofollow))))
    (unwind-protect (sb-posix:fsync fd) (sb-posix:close fd))))

;; Serialize short registry updates across independent CLI processes. Neither
;; the passphrase prompt nor upstream authentication runs under this lock.
(sb-alien:define-alien-routine ("flock" registry-flock) sb-alien:int
  (fd sb-alien:int) (operation sb-alien:int))

(defun with-registry-update (function)
  (check-private-directory *credential-root*)
  (let ((fd (sb-posix:open *credential-root* (logior sb-posix:o-directory sb-posix:o-nofollow))))
    (unwind-protect
         (progn
           (unless (zerop (registry-flock fd 6)) ; LOCK_EX | LOCK_NB
             (fail "registry-busy"))
           (funcall function))
      (sb-posix:close fd))))

(defun with-staging-directory (name function)
  (let ((stage (sb-posix:mkdtemp (concatenate 'string *credential-root* "/.stage-XXXXXX"))))
    (unwind-protect
         (funcall function stage)
      (when (probe-file stage)
        (dolist (type '("age" "json"))
          (let ((path (profile-file name type stage)))
            (when (probe-file path) (sb-posix:unlink path))))
        (sb-posix:rmdir stage)))))

(defun remove-profile (name &optional (control #'control-call))
  (with-registry-update
   (lambda ()
     (check-private-directory (profile-directory name))
     (checked-profile-file name "age")
     (checked-profile-file name "json")
     (funcall control (obj "command" "lock" "name" name))
     (with-staging-directory name
       (lambda (dir)
         (sb-posix:rename (profile-directory name) dir)
         (sync-directory *credential-root*))))))

(defun require-age-success (process)
  (sb-ext:process-wait process)
  (unless (and (eq :exited (sb-ext:process-status process))
               (zerop (sb-ext:process-exit-code process)))
    (fail "age-failed")))

(defun read-record (stream &optional age-process)
  (let ((buffer (make-array (1+ +record-limit+) :element-type '(unsigned-byte 8))))
    (unwind-protect
         (let ((size (read-sequence buffer stream)))
            (when (and age-process (zerop size)) (require-age-success age-process))
           (unless (<= 1 size +record-limit+) (fail "invalid-record"))
           (when age-process (require-age-success age-process))
           (decode-json (sb-ext:octets-to-string buffer :end size :external-format :utf-8)
                        :reject-duplicates t))
      (fill buffer 0))))

(defun sha256-input (input)
  ;; Hash stdin to get a fixed output independent of the file name.
  (let ((process (sb-ext:run-program "/usr/bin/sha256sum" nil :environment nil
                                     :input input :output :stream :error nil :wait nil
                                     :external-format :utf-8)))
    (unwind-protect
         (sb-ext:with-timeout 5
           (let ((line (read-line (sb-ext:process-output process) nil nil)))
             (sb-ext:process-wait process)
             (unless (and (eq :exited (sb-ext:process-status process))
                          (zerop (sb-ext:process-exit-code process))
                          (= 67 (length line)) (string= "  -" line :start2 64))
               (fail "digest-failed"))
             (subseq line 0 64)))
      (when (sb-ext:process-alive-p process)
        (ignore-errors (sb-ext:process-kill process 9))
        (sb-ext:process-wait process))
      (sb-ext:process-close process))))

(defun ca-sha256 (path)
  (trusted-broker-path path)
  (sha256-input path))

(defun profile-metadata (name definition origin account ca)
  (check-origin origin)
  (unless (and (stringp account) (<= 1 (length (utf8 account)) 255)
               (every (lambda (ch) (char<= #\Space ch #\~)) account))
    (fail "invalid-account"))
  (let ((data (obj "name" (check-name name) "definition" (definition-text definition)
                   "definition-sha256" (definition-digest definition)
                   "origin" origin "account" account)))
    (when ca
      (setf (gethash "ca" data) ca (gethash "ca-sha256" data) (ca-sha256 ca)))
    data))

(defun check-fields (data expected)
  (unless (and (= (hash-table-count data) (hash-table-count expected))
               (loop for key being the hash-keys of expected
                     always (equal (getv data key) (getv expected key))))
    (fail "binding-changed"))
  data)

(defun stored-metadata (name &key verify allow-obsolete)
  (check-private-directory *credential-root*)
  (check-private-directory (profile-directory name))
  (with-open-file (input (checked-profile-file name "json") :element-type '(unsigned-byte 8))
    (let* ((data (read-record input))
           (text (getv data "definition"))
           (raw (when (and allow-obsolete (stringp text)
                           (<= (length (utf8 text)) +definition-limit+))
                  (decode-json text :reject-duplicates t))))
      (when (and (hash-table-p raw) (eql 2 (getv raw "version")))
        (unless (equal text (encode-json raw :canonical t)) (fail "binding-changed"))
        (let ((definition (make-definition :text text)))
          (check-fields data (profile-metadata name definition (getv data "origin")
                                               (getv data "account") (getv data "ca")))
          (return-from stored-metadata (values data :obsolete))))
      (let ((definition (parse-definition text)))
      (if verify
          (check-fields data (profile-metadata name definition (getv data "origin")
                                               (getv data "account") (getv data "ca")))
          (unless (and (equal name (getv data "name"))
                       (equal (definition-text definition) (getv data "definition"))
                       (equal (definition-digest definition) (getv data "definition-sha256")))
            (fail "binding-changed")))
        (values data definition)))))

(defun bind-secret (metadata secret)
  (unless (and (stringp secret) (<= 1 (length (utf8 secret)) 4094)
               (every (lambda (c) (and (>= (char-code c) 32) (/= (char-code c) 127))) secret))
    (fail "invalid-secret"))
  (let ((record (obj "secret" secret)))
    (maphash (lambda (key value) (setf (gethash key record) value)) metadata)
    record))

(defconstant +body-secret-count-limit+ 64)

(defun check-record (record)
  "Validate both legacy and versioned encrypted records."
  (let* ((definition (parse-definition (getv record "definition")))
         (metadata (profile-metadata (getv record "name") definition
                                     (getv record "origin") (getv record "account")
                                     (getv record "ca")))
         (expected (bind-secret metadata (getv record "secret"))))
    (multiple-value-bind (version present) (gethash "version" record)
      (when present
        (unless (eql version 1) (fail "invalid-record"))
        (let ((secrets (getv record "bodySecrets")))
          (unless (and (hash-table-p secrets)
                       (<= (hash-table-count secrets) +body-secret-count-limit+))
            (fail "invalid-record"))
          (maphash (lambda (name value)
                     (check-name name)
                     (unless (and (stringp value) (<= 1 (length (utf8 value)) 4094))
                       (fail "invalid-record")))
                   secrets)
          (setf (gethash "version" expected) 1
                (gethash "bodySecrets" expected) secrets))))
    (check-fields record expected)
    definition))

(defun check-record-binding (record metadata)
  (check-record record)
  (let ((expected (bind-secret metadata (getv record "secret"))))
    (when (nth-value 1 (gethash "version" record))
      (setf (gethash "version" expected) 1
            (gethash "bodySecrets" expected) (getv record "bodySecrets")))
    (check-fields record expected)))

(sb-alien:define-alien-routine ("tcgetpgrp" tty-group) sb-alien:int (fd sb-alien:int))
(sb-alien:define-alien-routine ("tcsetpgrp" set-tty-group) sb-alien:int
  (fd sb-alien:int) (group sb-alien:int))

;; SBCL spawns a new process group. Give age the foreground while it prompts
;; on /dev/tty. Plaintext crosses only the child's stdin or stdout pipe.
(defun run-age (tty arguments &optional plaintext ciphertext (reader #'read-record))
  (let* ((fd (sb-sys:fd-stream-fd tty)) (original (sb-posix:tcgetattr fd))
         (group (sb-posix:getpgrp)) (process nil))
    (unless (= group (tty-group fd)) (fail "foreground-tty-required"))
    (unwind-protect
         (sb-ext:with-timeout 120
           (sb-sys:without-interrupts
             (setf process (sb-ext:run-program "/usr/bin/age" arguments :wait nil
                                               :environment nil :error tty
                                               :input (if plaintext :stream ciphertext)
                                               :output (unless plaintext :stream)))
             (unless (zerop (set-tty-group fd (sb-ext:process-pid process)))
               (fail "tty-transfer-failed"))
             ;; It may have received SIGTTIN before the foreground transfer.
             (sb-ext:process-kill process sb-posix:sigcont))
           (when plaintext
             (write-sequence plaintext (sb-ext:process-input process))
             (close (sb-ext:process-input process)))
           (if plaintext
               (require-age-success process)
                (funcall reader (sb-ext:process-output process) process)))
      (sb-sys:without-interrupts
        (when process
          (when (sb-ext:process-alive-p process)
            (ignore-errors (sb-ext:process-kill process 9))
            (sb-ext:process-wait process))
          (sb-ext:process-close process))
        ;; The parent is in the background until tcsetpgrp succeeds.
        (sb-sys:enable-interrupt sb-posix:sigttou :ignore)
        (unwind-protect
             (progn
               (unless (zerop (set-tty-group fd group)) (fail "tty-restore-failed"))
               (sb-posix:tcsetattr fd sb-posix:tcsaflush original))
          (sb-sys:enable-interrupt sb-posix:sigttou :default))))))

;; Prototype: publish the encrypted identity and its public recipient together.
;; CREATE receives two paths and must create both files or signal an error. It
;; must derive the recipient from the exact identity that it encrypts.
(defun initialize-empty-identity-store (create)
  (check-private-directory *credential-root*)
  (let* ((destination (format nil "~A/.identity" *credential-root*))
         (stage (sb-posix:mkdtemp (format nil "~A/.identity-stage-XXXXXX" *credential-root*)))
         (encrypted (format nil "~A/identity.age" stage))
         (recipient (format nil "~A/recipient" stage)))
    (unwind-protect
         (progn
           (funcall create encrypted recipient)
           (dolist (path (list encrypted recipient))
             (let ((stat (sb-posix:lstat path)))
               (unless (and (sb-posix:s-isreg (sb-posix:stat-mode stat))
                            (= 1 (sb-posix:stat-nlink stat))
                            (= (sb-posix:geteuid) (sb-posix:stat-uid stat))
                            (<= 1 (sb-posix:stat-size stat) +encrypted-limit+))
                 (fail "unsafe-identity")))
             (sb-posix:chmod path #o600)
             (with-open-file (file path :element-type '(unsigned-byte 8))
               (sb-posix:fsync (sb-sys:fd-stream-fd file))))
           (sync-directory stage)
           (with-registry-update
            (lambda ()
              (unless (null (profile-names)) (fail "registry-not-empty"))
              ;; LSTAT also detects a dangling symlink, unlike PROBE-FILE.
              (when (handler-case (progn (sb-posix:lstat destination) t)
                      (sb-posix:syscall-error (e)
                        (if (= (sb-posix:syscall-errno e) sb-posix:enoent) nil (error e))))
                (fail "identity-exists"))
              (sb-posix:rename stage destination)
              (handler-case (sync-directory *credential-root*)
                (error () (fail "identity-durability-uncertain"))))))
      (when (probe-file stage)
        (dolist (path (list encrypted recipient))
          (when (probe-file path) (sb-posix:unlink path)))
        (sb-posix:rmdir stage)))))

(defun run-age-keygen (arguments &optional input)
  "Run age-keygen with bounded pipe I/O. INPUT and the result are octets."
  (let ((process nil)
        (buffer (make-string 4097))
        (text (when input (sb-ext:octets-to-string input :external-format :ascii))))
    (unwind-protect
         (sb-ext:with-timeout 10
           (setf process (sb-ext:run-program "/usr/bin/age-keygen" arguments
                                              :input (if input :stream nil)
                                              :output :stream :error nil :wait nil
                                              :environment nil :external-format :ascii))
           (when input
             (write-sequence text (sb-ext:process-input process))
             (close (sb-ext:process-input process)))
           (let ((size (read-sequence buffer (sb-ext:process-output process))))
             (unless (<= 1 size 4096) (fail "age-keygen-failed"))
             (require-age-success process)
             (sb-ext:string-to-octets buffer :end size :external-format :ascii)))
      (fill buffer #\Null)
      (when text (fill text #\Null))
      (when process
        (when (sb-ext:process-alive-p process)
          (ignore-errors (sb-ext:process-kill process 9))
          (sb-ext:process-wait process))
        (sb-ext:process-close process)))))

(defun initialize-global-identity (tty &optional (encrypt #'run-age))
  "Create an encrypted age identity and the recipient derived from it."
  (initialize-empty-identity-store
   (lambda (encrypted recipient-path)
     (let ((identity (run-age-keygen nil)))
       (unwind-protect
            (let ((recipient (run-age-keygen '("-y") identity)))
              (unless (and (<= 6 (length recipient) 256)
                           (equalp (subseq recipient 0 4) #(97 103 101 49))
                           (= 10 (aref recipient (1- (length recipient)))))
                (fail "age-keygen-failed"))
              (funcall encrypt tty (list "-p" "-o" encrypted) identity)
              (with-open-file (file recipient-path :direction :output :if-exists :error
                                    :element-type '(unsigned-byte 8))
                (write-sequence recipient file)))
         (fill identity 0))))))

(defun identity-file (name)
  (handler-case
      (let* ((directory (format nil "~A/.identity" *credential-root*))
             (path (format nil "~A/~A" directory name)))
        (check-private-directory directory)
        (trusted-broker-path path)
        (let ((stat (sb-posix:lstat path)))
          (unless (and (sb-posix:s-isreg (sb-posix:stat-mode stat))
                       (= #o600 (logand #o7777 (sb-posix:stat-mode stat)))
                       (= (sb-posix:geteuid) (sb-posix:stat-uid stat))
                       (= 1 (sb-posix:stat-nlink stat))
                       (<= 1 (sb-posix:stat-size stat) (if (equal name "recipient") 256 +encrypted-limit+)))
            (fail "unsafe-identity")))
        path)
    (sb-posix:syscall-error (e)
      (if (= (sb-posix:syscall-errno e) sb-posix:enoent)
          (fail "identity-missing")
          (error e)))))

(defun require-global-identity ()
  (identity-file "identity.age")
  (identity-file "recipient"))

(defvar *verified-identity-recipient* nil)
(defvar *check-identity-generation* nil)
(defvar *identity-diagnostic-stream* nil)

(defun identity-ciphertext-digest (stream)
  (file-position stream 0)
  (unwind-protect (sha256-input stream)
    (file-position stream 0)))

(defun check-identity-generation ()
  (unless *check-identity-generation* (fail "identity-not-verified"))
  (funcall *check-identity-generation*))

(defun identity-stat-unchanged-p (before after)
  (and (same-file-p before after)
       (= (sb-posix:stat-size before) (sb-posix:stat-size after))
       (= (sb-posix:stat-mtime before) (sb-posix:stat-mtime after))
       (= (sb-posix:stat-ctime before) (sb-posix:stat-ctime after))
       (= (sb-posix:stat-mode before) (sb-posix:stat-mode after))
       (= (sb-posix:stat-nlink before) (sb-posix:stat-nlink after))))

(defun read-identity (stream process)
  (let ((buffer (make-array 4097 :element-type '(unsigned-byte 8))))
    (unwind-protect
         (let ((size (read-sequence buffer stream)))
            (when (zerop size) (require-age-success process))
           (unless (<= 1 size 4096) (fail "invalid-identity"))
           (require-age-success process)
           (subseq buffer 0 size))
      (fill buffer 0))))

(defun with-global-identity (tty function &optional (decrypt #'run-age))
  (let* ((encrypted-path (identity-file "identity.age"))
         (recipient-path (identity-file "recipient"))
         (directory (format nil "~A/.identity" *credential-root*)))
    (with-open-stream (encrypted (sb-sys:make-fd-stream
                                  (sb-posix:open encrypted-path (logior sb-posix:o-rdonly sb-posix:o-nofollow))
                                  :input t :element-type '(unsigned-byte 8)))
      (with-open-stream (recipient-file (sb-sys:make-fd-stream
                                       (sb-posix:open recipient-path (logior sb-posix:o-rdonly sb-posix:o-nofollow))
                                       :input t :element-type '(unsigned-byte 8)))
        (let* ((encrypted-stat (sb-posix:fstat (sb-sys:fd-stream-fd encrypted)))
               (recipient-stat (sb-posix:fstat (sb-sys:fd-stream-fd recipient-file)))
               (directory-stat (sb-posix:lstat directory))
               (encrypted-digest (identity-ciphertext-digest encrypted))
               (buffer (make-array 257 :element-type '(unsigned-byte 8)))
               (size (read-sequence buffer recipient-file))
               (recipient (subseq buffer 0 size))
               (*identity-diagnostic-stream* tty)
               (*check-identity-generation*
                 (lambda ()
                   (unless (and (same-file-p directory-stat (sb-posix:lstat directory))
                                (identity-stat-unchanged-p encrypted-stat (sb-posix:fstat (sb-sys:fd-stream-fd encrypted)))
                                (identity-stat-unchanged-p encrypted-stat (sb-posix:lstat (identity-file "identity.age")))
                                (identity-stat-unchanged-p recipient-stat (sb-posix:fstat (sb-sys:fd-stream-fd recipient-file)))
                                (identity-stat-unchanged-p recipient-stat (sb-posix:lstat (identity-file "recipient")))
                                (equal encrypted-digest (identity-ciphertext-digest encrypted))
                                (progn
                                  (file-position recipient-file 0)
                                  (let* ((current (make-array 257 :element-type '(unsigned-byte 8)))
                                         (n (read-sequence current recipient-file)))
                                    (equalp recipient (subseq current 0 n)))))
                     (fail "identity-changed")))))
          (unless (<= 6 size 256) (fail "unsafe-identity"))
          (check-identity-generation)
          (let ((identity (funcall decrypt tty '("-d") nil encrypted #'read-identity)))
            (unwind-protect
                 (let ((*verified-identity-recipient* (run-age-keygen '("-y") identity)))
                   (unless (equalp *verified-identity-recipient* recipient) (fail "identity-mismatch"))
                   (check-identity-generation)
                   (funcall function identity))
              (fill identity 0))))))))

(defun decrypt-profile-with-identity (identity ciphertext-fd)
  ;; age reads the identity from stdin and the captured ciphertext from a
  ;; separate inherited descriptor. Keep it above the stdio descriptors.
  (let ((fd (sb-posix:fcntl ciphertext-fd sb-posix:f-dupfd 20)) (process nil))
    (unwind-protect
         (sb-ext:with-timeout 120
           (setf process (sb-ext:run-program "/usr/bin/age"
                                             (list "-d" "-i" "-" (format nil "/proc/self/fd/~D" fd))
                                              :input :stream :output :stream :error *identity-diagnostic-stream*
                                             :environment nil :wait nil :preserve-fds (list fd)))
           (write-sequence identity (sb-ext:process-input process))
           (close (sb-ext:process-input process))
           (read-record (sb-ext:process-output process) process))
      (when process
        (when (sb-ext:process-alive-p process)
          (ignore-errors (sb-ext:process-kill process 9))
          (sb-ext:process-wait process))
        (sb-ext:process-close process))
      (sb-posix:close fd))))

(defun encrypt-profile-to-recipient (record path)
  (check-enrollment-size record)
  (check-identity-generation)
  (let* ((recipient (string-right-trim '(#\Newline) (sb-ext:octets-to-string
                                                    *verified-identity-recipient* :external-format :ascii)))
         (bytes (utf8 (encode-json record)))
         (process nil))
    (unwind-protect
         (sb-ext:with-timeout 120
           (when (> (length bytes) +record-limit+) (fail "oversized-record"))
           (setf process (sb-ext:run-program "/usr/bin/age" (list "-r" recipient "-o" path)
                                              :input :stream :output nil :error *identity-diagnostic-stream*
                                             :environment nil :wait nil))
           (write-sequence bytes (sb-ext:process-input process))
           (close (sb-ext:process-input process))
           (require-age-success process))
      (fill bytes 0)
      (when process
        (when (sb-ext:process-alive-p process)
          (ignore-errors (sb-ext:process-kill process 9))
          (sb-ext:process-wait process))
        (sb-ext:process-close process)))))

(defun unlock-message (record seconds authorization)
  (obj "command" "unlock" "record" record "seconds" seconds "authorization" authorization))

(defun check-enrollment-size (record)
  ;; Reserve space for the longest daemon authorization and duration. Count
  ;; escaped strings exactly as write-frame does, not by character count.
  (let* ((message (unlock-message record 9223372036854775807
                                  (make-string +authorization-limit+ :initial-element #\0)))
         (bytes (utf8 (encode-json message))))
    (unwind-protect (check-frame-lengths (length bytes) 0)
      (fill bytes 0))))

(defun publish-profile (metadata encrypt)
  (let ((name (getv metadata "name")))
    (check-private-directory *credential-root*)
    (with-staging-directory name
      (lambda (stage)
        (let ((path (profile-file name "age" stage)))
          (funcall encrypt path)
          (sb-posix:chmod path #o600)
          (with-open-file (file path :element-type '(unsigned-byte 8))
            (unless (<= 1 (file-length file) +encrypted-limit+) (fail "invalid-record"))
            (sb-posix:fsync (sb-sys:fd-stream-fd file))))
        (with-open-file (file (profile-file name "json" stage) :direction :output
                              :if-exists :error :element-type '(unsigned-byte 8))
          (write-sequence (utf8 (encode-json metadata)) file)
          (finish-output file)
          (sb-posix:fchmod (sb-sys:fd-stream-fd file) #o600)
          (sb-posix:fsync (sb-sys:fd-stream-fd file)))
        (sync-directory stage)
        (with-registry-update
         (lambda ()
            (when *check-identity-generation* (check-identity-generation))
           (when (probe-file (profile-directory name)) (fail "duplicate-profile"))
           (sb-posix:rename stage (profile-directory name))
           (sync-directory *credential-root*)))))))

(defun same-file-p (a b)
  (and (= (sb-posix:stat-dev a) (sb-posix:stat-dev b))
       (= (sb-posix:stat-ino a) (sb-posix:stat-ino b))))

(defun with-captured-profile (name function)
  "Capture and hold the profile and ciphertext identities through FUNCTION."
  (let (directory-fd file-fd metadata)
    (unwind-protect
         (progn
           (with-registry-update
            (lambda ()
              (setf metadata (stored-metadata name :verify t))
              (let ((path (checked-profile-file name "age")))
                (setf directory-fd (sb-posix:open (profile-directory name)
                                                  (logior sb-posix:o-directory sb-posix:o-nofollow))
                      file-fd (sb-posix:open path (logior sb-posix:o-rdonly sb-posix:o-nofollow))))))
           (funcall function metadata directory-fd file-fd))
      (when file-fd (sb-posix:close file-fd))
      (when directory-fd (sb-posix:close directory-fd)))))

(defun publish-record-update (name metadata directory-fd file-fd record encrypt
                              &optional (control #'control-call))
  (check-record-binding record metadata)
  (with-staging-directory name
    (lambda (stage)
      (let ((path (profile-file name "age" stage)))
        (funcall encrypt record path)
        (sb-posix:chmod path #o600)
        (with-open-file (file path :element-type '(unsigned-byte 8))
          (unless (<= 1 (file-length file) +encrypted-limit+) (fail "invalid-record"))
          (sb-posix:fsync (sb-sys:fd-stream-fd file)))
        (with-registry-update
         (lambda ()
            (when *check-identity-generation* (check-identity-generation))
           (check-fields metadata (stored-metadata name :verify t))
           (unless (and (same-file-p (sb-posix:fstat directory-fd)
                                     (sb-posix:lstat (profile-directory name)))
                        (same-file-p (sb-posix:fstat file-fd)
                                     (sb-posix:lstat (checked-profile-file name "age"))))
             (fail "binding-changed"))
           (funcall control (obj "command" "lock" "name" name))
           (sb-posix:rename path (profile-file name "age"))
           ;; A failure here is an uncertain durability outcome, not a rollback.
           (handler-case (sync-directory (profile-directory name))
             (error () (fail "record-durability-uncertain")))))))))
