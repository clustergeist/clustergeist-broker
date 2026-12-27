;;; Stage as an ordinary user: make && sbcl --script tests/broker-systemd.lisp
;;; In a disposable systemd VM with a trusted build and two local test logins:
;;;   sudo ./install-broker.sh --user alice
;;;   sudo sbcl --script tests/broker-systemd.lisp --live alice bob
;;; On a separate trusted terminal, add a synthetic profile and unlock it
;;; indefinitely against a loopback fixture. Reboot. Repeat the --live checks
;;; and verify locked status with sudo clustergeist-brokerctl status. Repeat
;;; after installing a newer build, then the original build, for the same UID.
;;;   sudo sh ./uninstall-broker.sh --system
;;; Confirm the unit and runtime sockets are gone and credentials retained.

(require :asdf)

(defun run (&rest args)
  (uiop:run-program args :output '(:string :stripped t) :error-output t))

(defun expect-denied (&rest args)
  (assert (= 1 (nth-value 2 (uiop:run-program args :ignore-error-status t)))))

(defun check-package ()
  (assert (not (equal "0" (run "id" "-u"))))
  (let ((root (run "mktemp" "-d" "/tmp/broker-package.XXXXXXXX"))
        (files '(("build/clustergeist-broker" "/usr/local/bin/clustergeist-broker" "755")
                 ("build/clustergeist-brokerctl" "/usr/local/bin/clustergeist-brokerctl" "755")
                 ("broker/clustergeist-broker.service" "/etc/systemd/system/clustergeist-broker.service" "644"))))
    (flet ((path (relative) (concatenate 'string root relative)))
      (unwind-protect
           (progn
             (run "sh" "install-broker.sh" "--destdir" root)
             (loop for (source relative mode) in files
                   do (run "cmp" source (path relative))
                      (assert (equal mode (run "stat" "-c" "%a" (path relative)))))
             (run "sh" "uninstall-broker.sh" "--destdir" root)
             (dolist (file files) (assert (not (probe-file (path (second file))))))
             (run "ln" "-s" (path "/etc") (path "/usr/local/bin/clustergeist-broker"))
             (dolist (script '("install-broker.sh" "uninstall-broker.sh"))
               (expect-denied "sh" script "--destdir" root)))
        (run "rm" "-rf" "--" root)))))

(defun check-live (client outsider)
  (assert (equal "0" (run "id" "-u")))
  (run "systemctl" "is-enabled" "clustergeist-broker.service")
  (run "systemctl" "is-active" "clustergeist-broker.service")
  (run "systemd-analyze" "verify" "/etc/systemd/system/clustergeist-broker.service")
  (assert (equal (run "id" "-u" client) (run "cat" "/etc/clustergeist-broker/client-uid")))
  (assert (equal "0:0:700" (run "stat" "-c" "%u:%g:%a" "/etc/clustergeist-broker/credentials")))
  (assert (equal "clustergeist-broker:clustergeist-clients:750"
                 (run "stat" "-c" "%U:%G:%a" "/run/clustergeist-broker")))
  (let ((socket "/run/clustergeist-broker/broker.sock")
        (control "/run/clustergeist-broker/control.sock"))
    (run "test" "-S" socket)
    (run "test" "-S" control)
    (run "runuser" "-u" client "--" "test" "-w" socket)
    (expect-denied "runuser" "-u" outsider "--" "test" "-w" socket)
    (dolist (user (list client outsider "clustergeist-broker"))
      (run "id" "-u" user)
      (expect-denied "runuser" "-u" user "--" "test" "-x" "/etc/clustergeist-broker/credentials"))
    (expect-denied "runuser" "-u" client "--" "test" "-w" control))
  (run "/usr/local/bin/clustergeist-brokerctl" "status"))

(let ((args (cdr sb-ext:*posix-argv*)))
  (cond ((null args) (check-package))
        ((and (= 3 (length args)) (equal "--live" (first args)))
         (check-live (second args) (third args)))
        (t (error "Expected no arguments or --live CLIENT OUTSIDER."))))
(write-line "Clustergeist packaging checks passed.")
