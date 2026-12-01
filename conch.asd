;;;; conch.asd — a from-scratch SSH-2 client in pure Common Lisp.

(asdf:defsystem :conch
  :description "A clean-room SSH-2 client in pure Common Lisp: the transport,
authentication and connection layers (RFC 4251-4254) with curve25519-sha256 key
exchange, ssh-ed25519 host keys, chacha20-poly1305@openssh.com, and publickey
auth. Cryptography from the sibling `natrium` library. No OpenSSH, no libssh, no
FFI; the only platform dependency is SBCL's sb-bsd-sockets."
  :version "0.0.1"
  :author "ynniv"
  :license "MIT"
  :depends-on ("natrium" "seal" "sb-bsd-sockets")
  :serial t
  :components
  ((:module "src"
    :serial t
    :components
    ((:file "packages")
     (:file "conditions")
     (:file "buffer")
     (:file "transport")
     (:file "cipher")
     (:file "kex")
     (:file "host-keys")
     (:file "auth")
     (:file "channel")
     (:file "scp")
     (:file "sftp")
     (:file "client")
     (:file "server"))))
  :in-order-to ((asdf:test-op (asdf:test-op "conch/test"))))

;;; Offline: conch's server and conch's client, one process, 127.0.0.1.  The tests
;;; against a real sshd (inspect/run-test.lisp and its siblings) need one listening on
;;; port 2222, so they stay out of this system and are run by hand.
(asdf:defsystem :conch/test
  :depends-on ("conch")
  :components ((:module "inspect" :components ((:file "server-test"))))
  ;; RUN signals an error on a failure: test-op ignores what PERFORM returns.
  :perform (asdf:test-op (o c) (uiop:symbol-call :conch.server-test :run)))
