(asdf:defsystem "clustergeist-integrations"
  :description "Client transport callbacks for Clustergeist Broker"
  :license "GPL-3.0-or-later"
  :depends-on ("clustergeist-broker/client")
  :components ((:file "integrations/transports"))
  :in-order-to ((asdf:test-op (asdf:test-op "clustergeist-integrations/tests"))))

(asdf:defsystem "clustergeist-integrations/tests"
  :depends-on ("clustergeist-integrations")
  :components ((:file "integrations/tests"))
  :perform (asdf:test-op (op system)
             (uiop:symbol-call :clustergeist-integrations :test-transports)))

(asdf:defsystem "clustergeist-integrations/luna"
  :description "Luna 2.2 request and response bridge"
  :depends-on ("clustergeist-integrations" "cl-luna-client")
  :components ((:file "integrations/luna"))
  :in-order-to ((asdf:test-op (asdf:test-op "clustergeist-integrations/luna-tests"))))

(asdf:defsystem "clustergeist-integrations/luna-tests"
  :depends-on ("clustergeist-integrations/luna")
  :components ((:file "integrations/luna-tests"))
  :perform (asdf:test-op (op system)
             (uiop:symbol-call :clustergeist-integrations :test-luna)))

(asdf:defsystem "clustergeist-integrations/trixd"
  :description "trixd OpenAPI client broker callback"
  :depends-on ("clustergeist-integrations" "cl-trixd-client")
  :components ((:file "integrations/trixd"))
  :in-order-to ((asdf:test-op (asdf:test-op "clustergeist-integrations/trixd-tests"))))

(asdf:defsystem "clustergeist-integrations/trixd-tests"
  :depends-on ("clustergeist-integrations/trixd")
  :components ((:file "integrations/trixd-tests"))
  :perform (asdf:test-op (op system)
             (uiop:symbol-call :clustergeist-integrations :test-trixd)))

(asdf:defsystem "clustergeist-integrations/slurm-tests"
  :depends-on ("clustergeist-integrations" "cl-slurm-rest")
  :components ((:file "integrations/slurm-tests"))
  :perform (asdf:test-op (op system)
             (uiop:symbol-call :clustergeist-integrations :test-slurm)))
