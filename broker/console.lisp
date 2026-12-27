(in-package #:clustergeist-broker)

(defparameter *brokerctl-usage*
  "Usage: clustergeist-brokerctl COMMAND
  add SERVICE NAME                 Enroll a luna, trixd, slurm or bearer profile
  unlock NAME --duration TIME      Use a positive duration, e.g. 90s, 30m, 2h, 30d
  unlock NAME --indefinite         Unlock until locked or restarted
  status                           List profiles and remaining time
  lock NAME | lock --all           Cancel pending and active sessions
  remove NAME                      Lock and delete the local enrollment")

(defun parse-lifetime (args)
  (when (equal args '("--indefinite")) (return-from parse-lifetime :null))
  (unless (and (= 2 (length args)) (equal (first args) "--duration"))
    (fail "duration-required"))
  (let* ((value (second args)) (end (1- (length value)))
         (unit (and (<= 1 end 19) (position (char value end) "smhd"))))
    (unless (and unit (loop for i below end always (char<= #\0 (char value i) #\9)))
      (fail "invalid-duration"))
    (let ((seconds (* (parse-integer value :end end) (aref #(1 60 3600 86400) unit))))
      (unless (<= 1 seconds (1- (ash 1 63))) (fail "invalid-duration"))
      seconds)))

(defun open-operator-tty ()
  (let ((fd (sb-posix:open "/dev/tty" sb-posix:o-rdwr)))
    (unless (logtest sb-posix:icanon (sb-posix:termios-lflag (sb-posix:tcgetattr fd)))
      (sb-posix:close fd)
      (fail "canonical-tty-required"))
    (sb-sys:make-fd-stream fd :input t :output t :buffering :none :external-format :utf-8)))

(defun prompt-line (tty prompt &key secret)
  ;; Read a single canonical line directly. Linux may truncate at 4095 bytes,
  ;; so reject an input that fills the buffer even if it ends in a newline.
  (let* ((fd (sb-sys:fd-stream-fd tty)) (original (sb-posix:tcgetattr fd))
         (buffer (make-array 4096 :element-type '(unsigned-byte 8)))
         (deadline (+ 60 (broker-boot-seconds))))
    (unwind-protect
         (progn
           (when secret
             (let ((hidden (sb-posix:tcgetattr fd)))
               (setf (sb-posix:termios-lflag hidden)
                     (logandc2 (sb-posix:termios-lflag hidden) (logior sb-posix:echo sb-posix:echonl)))
               (sb-posix:tcsetattr fd sb-posix:tcsaflush hidden)
               (when (logtest sb-posix:echo (sb-posix:termios-lflag (sb-posix:tcgetattr fd)))
                 (fail "tty-echo"))))
           (write-string prompt tty)
           (finish-output tty)
           (loop until (sb-sys:wait-until-fd-usable fd :input 1 nil)
                 when (>= (broker-boot-seconds) deadline) do (fail "prompt-expired"))
           (let ((size (sb-sys:with-pinned-objects (buffer)
                         (sb-posix:read fd (sb-sys:vector-sap buffer) (length buffer)))))
             (unless (and (< (broker-boot-seconds) deadline) (< 0 size (length buffer))
                          (= 10 (aref buffer (1- size))))
               (fail "invalid-input"))
             (sb-ext:octets-to-string buffer :end (1- size) :external-format :utf-8)))
      (fill buffer 0)
      (when secret
        (sb-sys:without-interrupts (sb-posix:tcsetattr fd sb-posix:tcsaflush original))
        (terpri tty)))))

(defun show-target (tty metadata)
  (format tty "~A (~A), account ~A at ~A, CA: ~A~%"
          (getv metadata "name") (getv metadata "service") (getv metadata "account")
          (getv metadata "origin") (or (getv metadata "ca") "system"))
  (finish-output tty))

(defun enroll-profile (service name)
  (check-service service)
  (check-name name)
  (when (member name (profile-names) :test #'equal) (fail "duplicate-profile"))
  (control-call (obj "command" "status"))
  (with-open-stream (tty (open-operator-tty))
    (let* ((origin (prompt-line tty "HTTPS origin: "))
           (account (prompt-line tty "Account: "))
           (ca (prompt-line tty "CA file (empty for system trust): "))
           (metadata (profile-metadata name service origin account (unless (equal ca "") ca))))
      (show-target tty metadata)
      (let ((secret (prompt-line tty (if (member service '("luna" "trixd") :test #'equal)
                                         "Password: " "Token: ") :secret t)))
        (unwind-protect
             (publish-profile metadata
                              (lambda (path)
                                (encrypt-profile tty (bind-secret metadata secret) path)))
          (fill secret #\Null)))))
  (sb-posix:syslog (logior sb-posix:log-authpriv sb-posix:log-notice)
                   "clustergeist-brokerctl enrolled profile=~A service=~A" name service)
  (format t "Added ~A (locked).~%" name))

(defun unlock-profile (name seconds)
  ;; Acquire a daemon ticket before prompting. Any later lock, remove, prepare
  ;; or restart invalidates it, even if age has not returned yet.
  (multiple-value-bind (metadata path ticket)
      (with-registry-update
       (lambda ()
         (values (stored-metadata name :verify t) (checked-profile-file name "age")
                 (getv (control-call (obj "command" "prepare" "name" name)) "ticket"))))
    (unless (stringp ticket) (fail "prepare-failed"))
    (with-open-stream (tty (open-operator-tty))
      (show-target tty metadata)
      (let* ((record (run-age tty (list "-d" path))) (secret (getv record "secret")))
        (unwind-protect
             (progn
               (check-fields metadata (stored-metadata name :verify t))
               (check-fields record (bind-secret metadata secret))
               (control-call (obj "command" "unlock" "record" record
                                  "seconds" seconds "ticket" ticket)))
          (when (stringp secret) (fill secret #\Null))))))
  (format t "Unlocked ~A.~%" name))

(defun show-status (profiles)
  (unless (and (vectorp profiles) (not (stringp profiles))) (fail "invalid-status"))
  (let ((names (profile-names)))
    (format t "~20A ~10A ~10A ~A~%" "PROFILE" "SERVICE" "STATE" "REMAINING")
    (dolist (name names)
      (let* ((data (stored-metadata name)) (service (getv data "service"))
             (active (find name profiles :key (lambda (p) (getv p "name")) :test #'equal))
             (time (getv active "seconds")))
        (when (and active (not (equal service (getv active "service"))))
          (fail "registry-mismatch"))
        (format t "~20A ~10A ~10A ~A~%" name service (if active "unlocked" "locked")
                (cond ((null active) "-") ((eq time :null) "indefinite")
                      ((typep time '(integer 0 *)) (format nil "~Ds" time))
                      (t (fail "invalid-status"))))))
    (when (find-if-not (lambda (active) (member (getv active "name") names :test #'equal)) profiles)
      (fail "registry-mismatch"))))

(defun run-console (args)
  (let ((command (first args)) (name (second args)))
    (cond ((equal args '("--help")) (write-line *brokerctl-usage*))
          ((and (equal command "add") (= 3 (length args)))
           (enroll-profile (second args) (third args)))
          ((equal command "unlock")
           (unlock-profile (check-name name) (parse-lifetime (cddr args))))
          ((equal args '("status")) (show-status (getv (control-call (obj "command" "status")) "profiles")))
          ((equal args '("lock" "--all")) (control-call (obj "command" "lock")))
          ((and (equal command "lock") (= 2 (length args)))
           (control-call (obj "command" "lock" "name" (check-name name))))
          ((and (equal command "remove") (= 2 (length args)))
           (remove-profile (check-name name))
           (sb-posix:syslog (logior sb-posix:log-authpriv sb-posix:log-notice)
                            "clustergeist-brokerctl removed profile=~A" name)
           (format t "Removed ~A.~%" name))
          (t (write-line *brokerctl-usage* *error-output*) (fail "invalid-arguments"))))
  t)
