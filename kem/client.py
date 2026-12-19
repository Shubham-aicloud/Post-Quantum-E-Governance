"""Hybrid key-exchange CLIENT. Run after the server:  python client.py"""
import socket
import x25519_kex, mlkem_kex, hybrid_combiner, aead
from net_utils import send_msg, recv_msg

HOST, PORT = "127.0.0.1", 9000


def main():
    with socket.create_connection((HOST, PORT)) as sock:
        server_x_pub = recv_msg(sock)
        server_kem_pub = recv_msg(sock)

        x_priv, x_pub = x25519_kex.generate_keypair()
        kem_ct, s_pq = mlkem_kex.client_encapsulate(server_kem_pub)
        s_classical = x25519_kex.derive_shared_secret(x_priv, server_x_pub)

        send_msg(sock, x_pub)
        send_msg(sock, kem_ct)

        transcript = hybrid_combiner.transcript_hash(server_x_pub, server_kem_pub, x_pub, kem_ct)
        session_key = hybrid_combiner.combine(s_classical, s_pq, transcript)
        print("[client] session key:", session_key.hex())

        send_msg(sock, aead.encrypt(session_key, b"Hello from a post-quantum client"))
        reply = aead.decrypt(session_key, recv_msg(sock))
        print("[client] decrypted reply:", reply.decode())


if __name__ == "__main__":
    main()
