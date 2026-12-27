(in-package #:clustergeist-broker)

;; Only brokerctl opens the registry. A profile directory is the publication
;; unit: either both files are visible under NAME, or neither is.
(defparameter *credential-root* "/etc/clustergeist-broker/credentials")
(defconstant +record-limit+ 32768)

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
                 (<= 1 (sb-posix:stat-size stat) (* 2 +record-limit+)))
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
           (unless (<= 1 size +record-limit+) (fail "invalid-record"))
           (when age-process (require-age-success age-process))
           (decode-json (sb-ext:octets-to-string buffer :end size :external-format :utf-8)
                        :reject-duplicates t))
      (fill buffer 0))))

(defun ca-sha256 (path)
  (trusted-broker-path path)
  ;; Hash stdin to get a fixed output independent of the file name.
  (let ((process (sb-ext:run-program "/usr/bin/sha256sum" nil :environment nil
                                    :input path :output :stream :error nil :wait nil)))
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

(defun check-service (service)
  (unless (member service '("luna" "trixd" "slurm" "bearer") :test #'equal)
    (fail "unknown-service"))
  service)

(defun profile-metadata (name service origin account ca)
  (check-origin origin)
  (unless (and (stringp account) (<= 1 (length (utf8 account)) 255)
               (every (lambda (ch) (char<= #\Space ch #\~)) account))
    (fail "invalid-account"))
  (let ((data (obj "name" (check-name name) "service" (check-service service)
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

(defun stored-metadata (name &key verify)
  (check-private-directory *credential-root*)
  (check-private-directory (profile-directory name))
  (with-open-file (input (checked-profile-file name "json") :element-type '(unsigned-byte 8))
    (let ((data (read-record input)))
      (check-service (getv data "service"))
      (unless (equal name (getv data "name")) (fail "binding-changed"))
      (when verify
        (check-fields data (profile-metadata name (getv data "service") (getv data "origin")
                                             (getv data "account") (getv data "ca"))))
      data)))

(defun bind-secret (metadata secret)
  (unless (and (stringp secret) (<= 1 (length (utf8 secret)) 4094)
               (every (lambda (c) (and (>= (char-code c) 32) (/= (char-code c) 127))) secret))
    (fail "invalid-secret"))
  (let ((record (obj "secret" secret)))
    (maphash (lambda (key value) (setf (gethash key record) value)) metadata)
    record))

(sb-alien:define-alien-routine ("tcgetpgrp" tty-group) sb-alien:int (fd sb-alien:int))
(sb-alien:define-alien-routine ("tcsetpgrp" set-tty-group) sb-alien:int
  (fd sb-alien:int) (group sb-alien:int))

;; SBCL spawns a new process group. Give age the foreground while it prompts
;; on /dev/tty. Plaintext crosses only the child's stdin or stdout pipe.
(defun run-age (tty arguments &optional plaintext)
  (let* ((fd (sb-sys:fd-stream-fd tty)) (original (sb-posix:tcgetattr fd))
         (group (sb-posix:getpgrp)) (process nil))
    (unless (= group (tty-group fd)) (fail "foreground-tty-required"))
    (unwind-protect
         (sb-ext:with-timeout 120
           (sb-sys:without-interrupts
             (setf process (sb-ext:run-program "/usr/bin/age" arguments :wait nil
                                               :environment nil :error tty
                                               :input (when plaintext :stream)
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
               (read-record (sb-ext:process-output process) process)))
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

(defun encrypt-profile (tty record path)
  (let ((bytes (utf8 (encode-json record))))
    (unwind-protect
         (progn
           (when (> (length bytes) +record-limit+) (fail "oversized-record"))
           (run-age tty (list "-p" "-o" path) bytes))
      (fill bytes 0))))

(defun publish-profile (metadata encrypt)
  (let ((name (getv metadata "name")))
    (check-private-directory *credential-root*)
    (with-staging-directory name
      (lambda (stage)
        (let ((path (profile-file name "age" stage)))
          (funcall encrypt path)
          (sb-posix:chmod path #o600)
          (with-open-file (file path) (sb-posix:fsync (sb-sys:fd-stream-fd file))))
        (with-open-file (file (profile-file name "json" stage) :direction :output
                              :if-exists :error :element-type '(unsigned-byte 8))
          (write-sequence (utf8 (encode-json metadata)) file)
          (finish-output file)
          (sb-posix:fchmod (sb-sys:fd-stream-fd file) #o600)
          (sb-posix:fsync (sb-sys:fd-stream-fd file)))
        (sync-directory stage)
        (with-registry-update
         (lambda ()
           (when (probe-file (profile-directory name)) (fail "duplicate-profile"))
           (sb-posix:rename stage (profile-directory name))
           (sync-directory *credential-root*)))))))
