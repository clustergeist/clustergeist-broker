;;;; Complete response-filter benchmark. Run through benchmark-filter.sh so each
;;;; case has an independent process peak RSS. Synthetic values only.
(require :asdf)
(load "load.lisp")
(asdf:load-system :clustergeist-broker)
(in-package #:clustergeist-broker)

(defun benchmark-env-integer (name default)
  (let ((value (uiop:getenv name)))
    (if value (parse-integer value :junk-allowed nil) default)))

(defun benchmark-body (size secret hits)
  ;; One JSON string, exactly SIZE octets. Secret occurrences are evenly spaced.
  (let* ((prefix "{\"data\":\"") (suffix "\"}")
         (body (make-string size :initial-element #\a))
         (first (length prefix)) (last (- size (length suffix)))
         (width (length secret)))
    (assert (and (> size (+ (length prefix) (length suffix)))
                 (or (zerop hits) (>= (floor (- last first) hits) width))))
    (replace body prefix)
    (replace body suffix :start1 last)
    (dotimes (i hits)
      (replace body secret :start1 (+ first (floor (* i (- last first)) hits))))
    (utf8 body)))

(defun benchmark-filter ()
  (let* ((workers (benchmark-env-integer "FILTER_BENCH_WORKERS" 1))
         (runs (benchmark-env-integer "FILTER_BENCH_RUNS" 3))
         (size (benchmark-env-integer "FILTER_BENCH_BYTES" (* 16 1024 1024)))
         (hits (benchmark-env-integer "FILTER_BENCH_HITS" 0))
         (secret "synthetic-secret-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789")
         (definition (parse-definition
                      "{\"version\":3,\"label\":\"benchmark\",\"credential\":{\"kind\":\"static\",\"expiry\":\"none\"},\"inject\":[{\"header\":\"Authorization\",\"value\":\"Bearer {secret}\"}],\"response\":{\"redactJson\":[[\"private\"]]}}"))
         (fields '(("Content-Type" . "application/json")))
         (input (benchmark-body size secret hits))
         ;; Each active request owns a response buffer, as it does in the daemon.
         (inputs (loop repeat workers collect (copy-seq input)))
         (gate (sb-thread:make-semaphore :count 0))
         (ready (sb-thread:make-semaphore :count 0))
         (threads nil))
    (assert (and (plusp workers) (plusp runs) (not (minusp hits))))
    (sb-ext:gc :full t)
    (let ((allocated-before (sb-ext:get-bytes-consed))
          (wall-start nil))
      (setf threads
            (loop for bytes in inputs collect
              (sb-thread:make-thread
               (lambda ()
                 (sb-thread:signal-semaphore ready)
                 (sb-thread:wait-on-semaphore gate)
                 (loop repeat runs collect
                   (let ((start (get-internal-real-time)))
                     (multiple-value-bind (out-fields out-bytes filtered)
                         (filter-response definition fields bytes (list secret))
                       (declare (ignore out-fields))
                       (let ((elapsed (/ (- (get-internal-real-time) start)
                                         (float internal-time-units-per-second))))
                         (assert (eq (not (null filtered)) (plusp hits)))
                         (if (zerop hits)
                             (assert (equalp bytes out-bytes))
                             (progn
                               (assert (< (length out-bytes) (length bytes)))
                               (assert (not (search (utf8 secret) out-bytes)))))
                         elapsed))))))))
      (dotimes (i workers) (sb-thread:wait-on-semaphore ready))
      (setf wall-start (get-internal-real-time))
      (sb-thread:signal-semaphore gate workers)
      (let* ((times (loop for thread in threads append (sb-thread:join-thread thread)))
             (wall (/ (- (get-internal-real-time) wall-start)
                      (float internal-time-units-per-second)))
             (allocated (- (sb-ext:get-bytes-consed) allocated-before)))
        (format t "filter bytes=~D hits=~D workers=~D runs/worker=~D calls=~D wall=~,3Fs max=~,3Fs allocated=~D bytes~%"
                size hits workers runs (length times) wall (reduce #'max times) allocated)))))

(benchmark-filter)
