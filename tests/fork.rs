//! A forked process must not be able to use what its parent holds: both would
//! seal different data with the same key and nonce.
#![cfg(unix)]

use aegis_zero::{
    server_handshake, AegisError, ClientHandshake, IdentitySecretKey, CLIENT_HELLO_LEN,
};

/// Runs `check` in a forked child and reports whether it returned true.
fn in_forked_child(check: impl FnOnce() -> bool) -> bool {
    // SAFETY: the child only runs `check` and leaves with `_exit`; it never
    // returns into the test harness.
    unsafe {
        let child = libc::fork();
        assert!(child >= 0, "fork failed");
        if child == 0 {
            libc::_exit(i32::from(!check()));
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(child, &mut status, 0), child);
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

#[test]
fn a_forked_child_cannot_use_the_handshake_or_the_session() {
    let identity = IdentitySecretKey::from_seed(&[7; 64]);
    let public = identity.public_key();
    let (pending, hello) = ClientHandshake::start().expect("start");
    assert_eq!(hello.len(), CLIENT_HELLO_LEN);
    let (mut server, reply) = server_handshake(&identity, &hello, b"fork").expect("server");

    // A handshake begun before the fork must not complete in both processes.
    let mut pending = Some(pending);
    assert!(in_forked_child(|| matches!(
        pending.take().map(|p| p.finish(&public, &reply, b"fork")),
        Some(Err(AegisError::SessionInvalidatedByFork))
    )));
    let finished = pending.take().expect("the parent's copy");
    let mut client = finished.finish(&public, &reply, b"fork").expect("client");

    let record = client.seal(b"from the parent", b"").expect("seal");
    assert!(in_forked_child(|| {
        let refused = Err(AegisError::SessionInvalidatedByFork);
        client.seal(b"from the child", b"") == refused
            && client.close(b"") == refused
            && server.open(&record, b"").err() == Some(AegisError::SessionInvalidatedByFork)
    }));

    // The parent carries on as before.
    let message = server.open(&record, b"").expect("open").expect("data");
    assert_eq!(message.as_slice(), b"from the parent");
}
