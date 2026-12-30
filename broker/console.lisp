(in-package #:clustergeist-broker)

(defparameter *brokerctl-usage*
  "Usage: clustergeist-brokerctl COMMAND
  add NAME --definition FILE       Enroll a profile with a trusted definition
  unlock NAME|--all --duration TIME      Use a positive duration, e.g. 90s, 30m, 2h, 30d
  unlock NAME|--all --indefinite         Unlock until locked or restarted
  status                           List profiles and remaining time
  lock NAME | lock --all           Cancel pending and active sessions
  remove NAME                      Lock and delete the local enrollment
  secret-add PROFILE NAME          Add a named body secret
  secret-replace PROFILE NAME      Replace a named body secret
  secret-remove PROFILE NAME       Remove a named body secret
  secret-list PROFILE              List body secret names")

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

(defun read-definition-file (path)
  (trusted-broker-path path)
  (let ((stat (sb-posix:lstat path)))
    (unless (and (zerop (sb-posix:stat-uid stat))
                 (zerop (logand #o022 (sb-posix:stat-mode stat)))
                 (<= 1 (sb-posix:stat-size stat) +definition-limit+))
      (fail "unsafe-definition")))
  (with-open-file (input path :element-type '(unsigned-byte 8))
    (let* ((bytes (make-array (1+ +definition-limit+) :element-type '(unsigned-byte 8)))
           (size (read-sequence bytes input)))
      (unless (<= 1 size +definition-limit+) (fail "invalid-definition"))
      (parse-definition (sb-ext:octets-to-string bytes :end size :external-format :utf-8)))))

(defun show-definition (tty definition)
  (format tty "Definition: ~D bytes, SHA-256 ~A~%Response rules: ~A~%"
          (length (utf8 (definition-text definition))) (definition-digest definition)
          (encode-json (definition-response definition) :canonical t)))

(defun show-target (tty metadata)
  (let* ((definition (parse-definition (getv metadata "definition")))
         (credential (definition-credential definition)))
    (format tty "~A (~A), account ~A at ~A, CA: ~A~%Credential: ~A~@[ at ~A~]~%"
            (getv metadata "name") (definition-label definition) (getv metadata "account")
            (getv metadata "origin") (or (getv metadata "ca") "system")
            (definition-kind definition) (getv credential "path"))
    (loop for rule across (definition-inject definition) for parts in (definition-templates definition)
          do (format tty "Inject ~A (~A)~%" (getv rule "header")
                     (if (member :secret parts) "secret" "account only")))
    (show-definition tty definition)
    (finish-output tty)))

(defun enroll-profile (name definition-path)
  (check-name name)
  (let ((definition (read-definition-file definition-path)))
    (when (member name (profile-names) :test #'equal) (fail "duplicate-profile"))
    ;; Profiles without the shared identity must be re-enrolled.
    (unless (handler-case (progn (sb-posix:lstat (format nil "~A/.identity" *credential-root*)) t)
              (sb-posix:syscall-error (e)
                (if (= (sb-posix:syscall-errno e) sb-posix:enoent) nil (error e))))
      (when (profile-names) (fail "re-enrollment-required")))
    (control-call (obj "command" "status"))
    (with-open-stream (tty (open-operator-tty))
      (unless (probe-file (format nil "~A/.identity" *credential-root*))
        (initialize-global-identity tty))
      (with-global-identity
       tty
       (lambda (identity)
         (declare (ignore identity))
         (show-definition tty definition)
         (let* ((origin (prompt-line tty "HTTPS origin: "))
                (account (prompt-line tty "Account: "))
                (ca (prompt-line tty "CA file (empty for system trust): "))
                (metadata (profile-metadata name definition origin account (unless (equal ca "") ca))))
           (show-target tty metadata)
           (let ((secret (prompt-line tty (if (equal (definition-kind definition) "password-login")
                                              "Password: " "Token: ") :secret t)))
             (unwind-protect
                  (let ((record (bind-secret metadata secret)))
                    (when (equal (definition-kind definition) "static") (authenticate record definition))
                    (publish-profile metadata (lambda (path) (encrypt-profile-to-recipient record path))))
               (fill secret #\Null)))))))
    (sb-posix:syslog (logior sb-posix:log-authpriv sb-posix:log-notice)
                     "clustergeist-brokerctl enrolled profile=~A" name)
    (format t "Added ~A (locked).~%" name)))

(defun clear-secret (value)
  (when (stringp value) (fill value #\Null)))

(defun clear-body-secrets (secrets)
  (when (hash-table-p secrets)
    (maphash (lambda (key value) (declare (ignore key)) (clear-secret value)) secrets)))

(defun unlock-profile (name seconds)
  (require-global-identity)
  (let ((file-fd nil))
    (unwind-protect
         (multiple-value-bind (metadata authorization)
             (with-registry-update
              (lambda ()
                 (require-global-identity)
                (let ((metadata (stored-metadata name :verify t)))
                  (setf file-fd (sb-posix:open (checked-profile-file name "age")
                                               (logior sb-posix:o-rdonly sb-posix:o-nofollow)))
                  (values metadata (getv (control-call (obj "command" "prepare" "name" name)) "authorization")))))
           (unless (and (stringp authorization) (<= 1 (length (utf8 authorization)) +authorization-limit+))
             (fail "prepare-failed"))
           (with-open-stream (tty (open-operator-tty))
             (show-target tty metadata)
             (with-global-identity
              tty
              (lambda (identity)
                (let* ((record (decrypt-profile-with-identity identity file-fd))
                       (secret (getv record "secret")))
                  (unwind-protect
                       (progn
                         (check-identity-generation)
                         (check-fields metadata (stored-metadata name :verify t))
                         (check-record-binding record metadata)
                         (control-call (unlock-message record seconds authorization)))
                    (clear-secret secret)
                    (clear-body-secrets (getv record "bodySecrets"))))))))
      (when file-fd (sb-posix:close file-fd))))
  (format t "Unlocked ~A.~%" name))

(defun check-captured-profile (item)
  (let ((name (first item)))
    (check-fields (second item) (stored-metadata name :verify t))
    (unless (and (same-file-p (sb-posix:fstat (third item))
                              (sb-posix:lstat (profile-directory name)))
                 (same-file-p (sb-posix:fstat (fourth item))
                              (sb-posix:lstat (checked-profile-file name "age"))))
      (fail "binding-changed"))))

(defun warn-uncertain-batch-preparation ()
  (ignore-errors
    (format *error-output* "Batch preparation uncertain: existing sessions may have been locked and reservations may remain until expiry, normally after 180 seconds.~%")))

(defun unlock-all (seconds)
  (let ((captured nil) (authorizations nil) (failed nil) (cleanup-failed nil))
    (unwind-protect
         (progn
           (with-registry-update
            (lambda ()
              (let ((names (profile-names)))
                (when (> (length names) +operation-limit+) (fail "busy"))
                (when names (require-global-identity))
                (dolist (name names)
                  (let ((item (list name nil nil nil)))
                    (push item captured)
                    (setf (second item) (stored-metadata name :verify t)
                          (third item) (sb-posix:open (profile-directory name)
                                                     (logior sb-posix:o-directory sb-posix:o-nofollow))
                          (fourth item) (sb-posix:open (checked-profile-file name "age")
                                                      (logior sb-posix:o-rdonly sb-posix:o-nofollow)))))
                (setf captured (nreverse captured)))))
           (when captured
             (with-open-stream (tty (open-operator-tty))
               (dolist (item captured) (show-target tty (second item)))
               (format tty "Existing sessions for these profiles will be replaced.~%")
               (finish-output tty)
               ;; Recheck the snapshot and reserve while updates are excluded.
               (with-registry-update
                (lambda ()
                  (require-global-identity)
                  (unless (equal (mapcar #'first captured) (profile-names))
                    (fail "binding-changed"))
                  (dolist (item captured) (check-captured-profile item))
                   (let ((items (getv (handler-case
                                         (control-call (obj "command" "prepare-all"
                                                            "names" (coerce (mapcar #'first captured) 'vector)))
                                       (error (condition)
                                         ;; These daemon rejections occur before batch mutation.
                                         (unless (and (typep condition 'broker-error)
                                                      (member (broker-error-code condition)
                                                              '("busy" "invalid-command") :test #'equal))
                                           (warn-uncertain-batch-preparation))
                                         (error condition)))
                                      "authorizations")))
                    (when (and (vectorp items) (not (stringp items)))
                      (setf authorizations
                            (coerce (loop for item across items
                                          for token = (getv item "authorization")
                                          when (and (stringp token)
                                                    (<= 1 (length (utf8 token)) +authorization-limit+))
                                            collect token)
                                    'vector)))
                    (unless (and (vectorp items) (not (stringp items))
                                 (= (length items) (length captured))
                                 (= (length authorizations) (length captured))
                                 (loop for item across items for profile in captured
                                       always (equal (getv item "name") (first profile)))
                                 (= (length (remove-duplicates (coerce authorizations 'list) :test #'equal))
                                    (length authorizations)))
                       (warn-uncertain-batch-preparation)
                       (fail "prepare-failed")))))
               (with-global-identity
                tty
                (lambda (identity)
                  (loop for item in captured for authorization across authorizations do
                    (handler-case
                        (let* ((name (first item))
                               (metadata (second item))
                               (record (decrypt-profile-with-identity identity (fourth item))))
                          (unwind-protect
                               (progn
                                 (with-registry-update
                                  (lambda ()
                                    (check-identity-generation)
                                    (check-captured-profile item)
                                    (check-record-binding record metadata)))
                                 (control-call (unlock-message record seconds authorization))
                                 (format t "Unlocked ~A.~%" name))
                            (clear-secret (getv record "secret"))
                            (clear-body-secrets (getv record "bodySecrets"))))
                      (error (condition)
                        (setf failed t)
                        (format *error-output* "~A: ~A~%" (first item) (public-error condition)))))))))
           (when failed (fail "unlock-failed")))
      (when (and authorizations (plusp (length authorizations)))
        (handler-case (control-call (obj "command" "cancel" "authorizations" authorizations))
          (error ()
            (setf cleanup-failed t)
            (ignore-errors (format *error-output* "Batch authorization cleanup uncertain.~%")))))
      (dolist (item captured)
        (when (fourth item) (sb-posix:close (fourth item)))
        (when (third item) (sb-posix:close (third item)))))
    (when cleanup-failed (fail "cleanup-uncertain"))))

(defun show-status (profiles)
  (unless (and (vectorp profiles) (not (stringp profiles))) (fail "invalid-status"))
  (let ((names (profile-names)))
    (format t "~20A ~20A ~16A ~10A ~A~%" "PROFILE" "DEFINITION" "CREDENTIAL" "STATE" "REMAINING")
    (dolist (name names)
      (let* ((definition (nth-value 1 (stored-metadata name :allow-obsolete t)))
             (active (find name profiles :key (lambda (p) (getv p "name")) :test #'equal))
             (time (getv active "seconds")))
        (format t "~20A ~20A ~16A ~10A ~A~%" name
                (if (eq definition :obsolete) "re-enrollment required" (definition-label definition))
                (if (eq definition :obsolete) "-" (definition-kind definition))
                (if active "unlocked" "locked")
                (cond ((null active) "-") ((eq time :null) "indefinite")
                      ((typep time '(integer 0 *)) (format nil "~Ds" time))
                      (t (fail "invalid-status"))))))
    (when (find-if-not (lambda (active) (member (getv active "name") names :test #'equal)) profiles)
      (fail "registry-mismatch"))))

(defun update-body-secret (secrets name operation value)
  (multiple-value-bind (old present) (gethash name secrets)
    (when (and (eq operation :add) present) (fail "duplicate-secret"))
    (when (and (member operation '(:replace :remove)) (not present))
      (fail "unknown-secret"))
    (if (eq operation :remove)
        (remhash name secrets)
        (setf (gethash name secrets) (funcall value)))
    (clear-secret old)))

(defun edit-body-secrets (profile operation &optional name)
  (check-name profile)
  (when name (check-name name))
  (require-global-identity)
  (with-captured-profile
   profile
   (lambda (metadata directory-fd file-fd)
     (with-open-stream (tty (open-operator-tty))
       (show-target tty metadata)
       (with-global-identity
        tty
        (lambda (identity)
          (let* ((record (decrypt-profile-with-identity identity file-fd))
                 (credential (getv record "secret"))
                 (secrets (or (getv record "bodySecrets") (make-hash-table :test 'equal))))
            (unwind-protect
                 (progn
                   (check-record-binding record metadata)
                   (if (eq operation :list)
                       (format t "~{~A~%~}" (sort (loop for key being the hash-keys of secrets collect key) #'string<))
                       (progn
                         (update-body-secret secrets name operation
                                             (lambda () (prompt-line tty "Body secret: " :secret t)))
                         (setf (gethash "version" record) 1 (gethash "bodySecrets" record) secrets)
                         (check-record-binding record metadata)
                         (publish-record-update profile metadata directory-fd file-fd record
                                                #'encrypt-profile-to-recipient)
                         (format t "Updated ~A (locked).~%" profile))))
              (clear-secret credential)
              (clear-body-secrets secrets)))))))))

(defun run-console (args)
  (let ((command (first args)) (name (second args)))
    (cond ((equal args '("--help")) (write-line *brokerctl-usage*))
          ((and (equal command "add") (= 4 (length args)) (equal (third args) "--definition"))
           (enroll-profile name (fourth args)))
          ((equal command "unlock")
           (let ((seconds (parse-lifetime (cddr args))))
             (if (equal name "--all")
                 (unlock-all seconds)
                 (unlock-profile (check-name name) seconds))))
          ((and (equal command "secret-list") (= 2 (length args)))
           (edit-body-secrets name :list))
          ((and (member command '("secret-add" "secret-replace" "secret-remove") :test #'equal)
                (= 3 (length args)))
           (edit-body-secrets name (cond ((equal command "secret-add") :add)
                                         ((equal command "secret-replace") :replace)
                                         (t :remove)) (third args)))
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
