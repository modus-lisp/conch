;;;; inspect/server-test.lisp — conch's SSH server, exercised by conch's own client.
;;;;
;;;;   bin/test, or (conch.server-test:run) with conch/test loaded
;;;;
;;;; Runs the server in a thread and connects to it with CONCH:RUN in the same process:
;;;; a self-contained round trip of KEX + Ed25519 host key + publickey auth + exec, on
;;;; 127.0.0.1 at an ephemeral port.  The keys come from `ssh-keygen', since conch reads
;;;; OpenSSH's private-key format.  (The server also interoperates with real OpenSSH:
;;;; run it with
;;;;   (conch:serve 2222 :host-key "host_ed25519" :exec (lambda (c) ...))
;;;; and connect with  ssh -p 2222 -i client_ed25519 user@127.0.0.1 'echo hi'.)

(defpackage #:conch.server-test (:use #:cl) (:export #:run))
(in-package #:conch.server-test)

(defun round-trip (dir)
  "=> (values ok output exit-status)."
  (let ((host (format nil "~ahost" dir))
        (client (format nil "~aclient" dir)))
    (dolist (k (list host client))
      (uiop:run-program (list "ssh-keygen" "-t" "ed25519" "-f" k "-N" "" "-q")))
    (multiple-value-bind (sec pub) (conch::load-private-key client)
      (declare (ignore sec))
      (multiple-value-bind (hs hp) (conch::load-private-key host)
        (let* ((listen (conch::tcp-listen 0 :address "127.0.0.1"))
               (port (nth-value 1 (sb-bsd-sockets:socket-name listen)))
               (server
                 (sb-thread:make-thread
                  (lambda ()
                    (handler-case
                        (conch::serve-connection
                         (conch::accept-conn listen) hs hp
                         :authorized-keys (list pub)
                         :exec (lambda (cmd)
                                 (values (format nil "conch-server ran: ~a~%" cmd) 0)))
                      (error (e) (format t "~&server thread error: ~a~%" e))))
                  :name "conch server-test")))
          (unwind-protect
               (multiple-value-bind (out status)
                   (conch:run "127.0.0.1" "echo from-conch-client"
                              :port port :user "tester" :identity client
                              :host-key-verifier (lambda (blob) (declare (ignore blob)) t))
                 ;; exactly the output: the stdout buffer once came back whole, NULs and all
                 (values (and (equal out (format nil "conch-server ran: echo from-conch-client~%"))
                              (eql status 0))
                         out status))
            (ignore-errors (sb-thread:join-thread server :default nil :timeout 10))
            (ignore-errors (sb-bsd-sockets:socket-close listen))))))))

(defun run ()
  "Signals an error on failure: test-op ignores what PERFORM returns."
  (let ((dir (uiop:ensure-directory-pathname
              (format nil "~aconch-servertest-~36r/" (uiop:temporary-directory)
                      (random (expt 36 8) (make-random-state t))))))
    (ensure-directories-exist dir)
    (format t "~&=== conch server <- conch client ===~%")
    (unwind-protect
         (multiple-value-bind (ok out status) (round-trip (namestring dir))
           (format t "  ~:[FAIL~;ok  ~]  exec round trip, exit ~a~%" ok status)
           (unless ok (error "conch server round trip failed: ~s, exit ~a" out status))
           t)
      (uiop:delete-directory-tree dir :validate t :if-does-not-exist :ignore))))
