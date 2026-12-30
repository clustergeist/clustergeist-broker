(asdf:defsystem "clustergeist-broker/client"
  :description "Clustergeist Unix socket client"
  :license "GPL-3.0-or-later"
  :depends-on ("sb-bsd-sockets" "sb-posix")
  :serial t :pathname "broker/"
  :components ((:file "core") (:file "json") (:file "wire")))

(asdf:defsystem "clustergeist-broker"
  :description "Local authentication broker and operator console"
  :license "GPL-3.0-or-later"
  :depends-on ("clustergeist-broker/client")
  :serial t :pathname "broker/"
  :components ((:file "linux") (:file "transport") (:file "filter") (:file "definition")
               (:file "auth") (:file "operations")
               (:file "storage") (:file "instance") (:file "control") (:file "server")
               (:file "daemon") (:file "console") (:file "main"))
  :in-order-to ((asdf:test-op (asdf:test-op "clustergeist-broker/tests"))))

(asdf:defsystem "clustergeist-broker/tests"
  :depends-on ("clustergeist-broker")
  :serial t :pathname "tests/"
  :components ((:file "wire") (:file "transport") (:file "filter") (:file "auth") (:file "console")
               (:file "sessions") (:file "response-security"))
  :perform (asdf:test-op (op system)
             (dolist (suite '(test-wire test-transport test-filter test-auth test-console test-sessions test-response-security))
               (format t "~&Running ~A~%" suite)
               (uiop:symbol-call :clustergeist-broker suite))))
