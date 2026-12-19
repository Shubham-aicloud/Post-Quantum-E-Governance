"""Hybrid key-exchange SERVER. Run this first:  python server.py"""
import socket
import x25519_kex, mlkem_kex, hybrid_combiner, aead
from net_utils import send_msg, recv_msg

HOST, PORT = "127.0.0.1", 9000


def main():
    x_priv, x_pub = x25519_kex.generate_keypair()
    kem, kem_pub = mlkem_kex.server_keygen()

    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, PORT))
        listener.listen(1)
        print(f"[server] listening on {HOST}:{PORT}")
        conn, _ = listener.accept()
        with conn:
            send_msg(conn, x_pub)
            send_msg(conn, kem_pub)

            client_x_pub = recv_msg(conn)
            kem_ct = recv_msg(conn)

            s_classical = x25519_kex.derive_shared_secret(x_priv, client_x_pub)
            s_pq = mlkem_kex.server_decapsulate(kem, kem_ct)
            transcript = hybrid_combiner.transcript_hash(x_pub, kem_pub, client_x_pub, kem_ct)
            session_key = hybrid_combiner.combine(s_classical, s_pq, transcript)
            print("[server] session key:", session_key.hex())

            plaintext = aead.decrypt(session_key, recv_msg(conn))
            print("[server] decrypted:", plaintext.decode())
            send_msg(conn, aead.encrypt(session_key, b"Server received: " + plaintext))


if __name__ == "__main__":
    main()
