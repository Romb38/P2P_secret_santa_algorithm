import hashlib
import os
import random
from collections import defaultdict, deque
from multiprocessing import Process, Queue
from queue import Empty
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PARTICIPANTS = ["Alice", "Bob", "Claire", "Carole", "Dave", "Eve", "Fernand"]
ABORT_STEP = "ABORT_MISSION"
SIG_LENGTH_OCTETS = 384
KEY_SIZE = 3072
PUBLIC_EXPONENT = 65537
TIMEOUT = 60


class ShouldRetry(Exception):
    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(self.message)


class Aborted(Exception):
    def __init__(self, sender: str, reason: str) -> None:
        self.sender, self.reason = sender, reason
        super().__init__(f"abandon annoncé par {sender} : {reason}")


def canonical_digest(obj: Any) -> bytes:
    """Hash déterministe d'un payload (bytes, str, int, list, tuple, dict).

    Chaque valeur est encodée avec un tag de type et sa longueur, et les dicts
    sont triés par clé : deux participants qui ont reçu les mêmes données
    obtiennent exactement le même digest, quel que soit l'ordre d'arrivée.
    """
    h = hashlib.sha256()

    def enc(o: Any) -> None:
        if isinstance(o, (bytes, bytearray)):
            h.update(b"b" + len(o).to_bytes(8, "big") + bytes(o))
        elif isinstance(o, str):
            raw = o.encode("utf-8")
            h.update(b"s" + len(raw).to_bytes(8, "big") + raw)
        elif isinstance(o, bool) or o is None:
            raise TypeError(f"type non supporté : {type(o)}")
        elif isinstance(o, int):
            raw = str(o).encode()
            h.update(b"i" + len(raw).to_bytes(8, "big") + raw)
        elif isinstance(o, (list, tuple)):
            h.update(b"l" + len(o).to_bytes(8, "big"))
            for item in o:
                enc(item)
        elif isinstance(o, dict):
            h.update(b"d" + len(o).to_bytes(8, "big"))
            for k in sorted(o, key=lambda k: canonical_digest(k)):
                enc(k)
                enc(o[k])
        else:
            raise TypeError(f"type non supporté : {type(o)}")

    enc(obj)
    return h.digest()


class Inbox:
    def __init__(self, queue: Queue, name: str, boxes: dict[str, Queue]) -> None:
        self.queue = queue
        self.name = name
        self.boxes = boxes
        self.pending: dict[str, deque] = defaultdict(deque)

    def get(self, step: str) -> tuple[str, Any]:
        while not self.pending[step]:
            try:
                msg_step, sender, payload = self.queue.get(timeout=TIMEOUT)
            except Empty:
                raise ShouldRetry(f"{self.name} : timeout while waiting for {step}")
            self.pending[msg_step].append((sender, payload))
            if msg_step == ABORT_STEP:
                raise Aborted(sender, str(payload))
        return self.pending[step].popleft()

    def gather(self, step: str) -> dict[str, Any]:
        """Reçoit exactement un message par participant pour `step`.

        Refuse les doublons au lieu de les écraser silencieusement (ce que
        faisait dict(...)) et vérifie que l'ensemble des expéditeurs est
        exactement PARTICIPANTS.
        """
        received: dict[str, Any] = {}
        for _ in PARTICIPANTS:
            sender, payload = self.get(step)
            if sender in received:
                raise ShouldRetry(
                    f"{self.name} : {sender} a envoyé deux messages ({step})"
                )
            received[sender] = payload
        if set(received) != set(PARTICIPANTS):
            raise ShouldRetry(f"{self.name} : expéditeurs inattendus pour {step}")
        return received

    def echo_check(self, step: str, data: Any) -> None:
        """Écho : vérifie que tout le monde a reçu exactement la même chose.

        Chacun diffuse le digest de ce qu'il a reçu pour `step`, puis compare
        avec les digests des autres. Une seule divergence => abandon.
        Garantie obtenue : « cohérence ou abandon ». Un tricheur ne peut plus
        envoyer des valeurs différentes à des participants honnêtes sans être
        détecté ; il peut seulement provoquer un abandon.
        """
        echo_step = f"{step}#echo"
        my_digest = canonical_digest([echo_step, data])
        for to in self.boxes:
            send(self.boxes, to, echo_step, self.name, my_digest)

        digests = self.gather(echo_step)
        divergents = sorted(p for p, d in digests.items() if d != my_digest)
        if divergents:
            raise ShouldRetry(
                f"{self.name} : équivocation détectée à l'étape {step} "
                f"(vue différente chez {', '.join(divergents)})"
            )


def send(boxes: dict[str, Queue], to: str, step: str, name: str, payload: Any) -> None:
    boxes[to].put((step, name, payload))


def send_to_all(
    step: str,
    message: Any,
    name: str,
    boxes: dict[str, Queue],
    inbox: Inbox,
    wait_get: bool = True,
) -> dict[str, Any] | None:
    for to in boxes:
        send(boxes, to, step, name, message)
    if wait_get:
        received = inbox.gather(step)
        inbox.echo_check(step, received)
        return received
    return None


def load_rsa_public_key(name: str, pem: Any) -> rsa.RSAPublicKey:
    """Charge une clé publique reçue et refuse tout ce qui n'est pas RSA-3072, e=65537."""
    if not isinstance(pem, bytes):
        raise ShouldRetry(f"{name} : clé reçue de type {type(pem).__name__}")
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ShouldRetry(f"{name} : clé illisible")
    if not isinstance(key, rsa.RSAPublicKey):
        raise ShouldRetry(f"{name} : clé non RSA ({type(key).__name__})")
    if key.key_size != KEY_SIZE:
        raise ShouldRetry(
            f"{name} : taille de clé {key.key_size} au lieu de {KEY_SIZE}"
        )
    if key.public_numbers().e != PUBLIC_EXPONENT:
        raise ShouldRetry(f"{name} : exposant public inattendu")
    return key


def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def aes_encrypt(key: bytes, message: bytes) -> bytes:
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, message, None)
    return nonce + ciphertext


def aes_decrypt(key: bytes, encrypted_data: bytes) -> bytes:
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def exchanges_public_keys(
    public_key: rsa.RSAPublicKey, name: str, boxes: dict[str, Queue], inbox: Inbox
) -> dict:
    public_key_bytes = serialize_public_key(public_key)

    public_keys = send_to_all("id_share", public_key_bytes, name, boxes, inbox)

    for part in public_keys:
        public_keys[part] = load_rsa_public_key(name, public_keys[part])

    if len({canonical(k) for k in public_keys.values()}) != len(PARTICIPANTS):
        raise ShouldRetry(f"{name} : two participants have the same id key")

    return public_keys


def onioning(
    id_public_keys: dict[str, rsa.RSAPublicKey],
    pseudo_public_key: rsa.RSAPublicKey,
) -> dict:
    sorted_id_public_keys = {key: id_public_keys[key] for key in sorted(id_public_keys)}
    onioned_pseudo_public_key = {"value": serialize_public_key(pseudo_public_key)}

    for part_name, key in sorted_id_public_keys.items():
        aes_key = AESGCM.generate_key(bit_length=256)
        onioned_pseudo_public_key["value"] = aes_encrypt(
            aes_key, onioned_pseudo_public_key["value"]
        )
        onioned_pseudo_public_key[part_name] = key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    return onioned_pseudo_public_key


def canonical(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def check_pki_in_list(
    name: str, pseudo_public_key: rsa.RSAPublicKey, randomized_pki: list[bytes]
) -> int:
    if len(randomized_pki) != len(PARTICIPANTS):
        raise ShouldRetry(f"{name} : pseudos count invalid")

    received = [canonical(load_rsa_public_key(name, p)) for p in randomized_pki]

    if len(set(received)) != len(received):
        raise ShouldRetry(f"{name} : duplicates in list")

    if canonical(pseudo_public_key) not in received:
        raise ShouldRetry(f"{name} : my key is missing")

    return received.index(canonical(pseudo_public_key))


def unonioning(
    name: str, id_private_key: rsa.RSAPrivateKey, onions_recu: list[dict]
) -> list:
    if len(onions_recu) != len(PARTICIPANTS):
        raise ShouldRetry(
            f"{name}: Number of onion received differ from participants number"
        )

    for onion in onions_recu:
        try:
            crypted_aes_key = onion.pop(name)
        except KeyError:
            raise ShouldRetry(f"{name} : Invalid onion fetched")

        aes_key = id_private_key.decrypt(
            crypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        onion["value"] = aes_decrypt(aes_key, onion["value"])
    return onions_recu


def check_rand_hashed_in_list(
    name: str, hash_dict: dict[str, Any], rand_num_dict: dict[str, Any]
) -> None:
    if len(hash_dict) != len(rand_num_dict):
        raise ShouldRetry(
            f"{name} : hash_dict length and rand_num_dict length doesn't match"
        )

    for part in PARTICIPANTS:
        if not part in hash_dict:
            raise ShouldRetry(f"{name}: {part} wasn't found in the list")

    for part, rand_num in rand_num_dict.items():
        hashed_num = hashlib.sha256(rand_num).hexdigest()
        if hashed_num != hash_dict.get(part, None):
            raise ShouldRetry(f"{name} : {part} hashed_rand_num is not in hash_dict")


def get_gifter_index(
    name: str, pseudo_public_key: rsa.RSAPublicKey, randomized_pki: list[bytes]
) -> int:
    return check_pki_in_list(name, pseudo_public_key, randomized_pki) - 1


def prepare_reveal_msg(
    name: str,
    seed: str,
    public_key_gifter: rsa.RSAPublicKey,
    id_private_key: rsa.RSAPrivateKey,
    pseudo_private_key: rsa.RSAPrivateKey,
    pseudo_public_key: rsa.RSAPublicKey,
) -> dict:

    aes_key = AESGCM.generate_key(bit_length=256)

    in_msg = bytearray(f"{name}", "utf-8") + canonical(pseudo_public_key)
    in_msg_signed = pseudo_private_key.sign(
        in_msg,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    in_msg_signed_id = id_private_key.sign(
        seed.encode("utf-8") + canonical(pseudo_public_key),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    msg = bytes(in_msg_signed) + bytes(in_msg_signed_id) + name.encode()
    encrypt_message = aes_encrypt(aes_key, msg)
    encrypt_key = public_key_gifter.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return {"key": encrypt_key, "value": encrypt_message}


def get_reveal_message(
    list_messages: dict[str, dict], name: str, pseudo_private_key: rsa.RSAPrivateKey
) -> tuple[str, bytes]:
    message = None
    giftee_name = None
    for part_name, encrypt_message in list_messages.items():
        try:
            crypted_aes_key = encrypt_message["key"]
            decrypt_aes_key = pseudo_private_key.decrypt(
                crypted_aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            # print(f"{name} should be associated with {part_name}")
            if message is None:
                try:
                    message = aes_decrypt(decrypt_aes_key, encrypt_message["value"])
                except ValueError as e:
                    raise ShouldRetry(f"{name}: {e}")
                giftee_name = part_name
            else:
                raise ShouldRetry(f"{name} : Multiple valid reveal message fetched")
        except ValueError:
            continue
        except InvalidTag:
            raise ShouldRetry(f"{name} : Invalid reveal message")
    if message is None:
        raise ShouldRetry(f"{name}: I have no giftee")

    return giftee_name, message


def verify_giftee(
    name: str,
    seed: str,
    signed_reveal_message: bytes,
    id_public_keys: dict[str, rsa.RSAPublicKey],
    anonimous_pki: list[bytes],
    pseudo_public_key: rsa.RSAPublicKey,
) -> str:
    in_msg_signed = signed_reveal_message[:SIG_LENGTH_OCTETS]
    in_msg_signed_id = signed_reveal_message[SIG_LENGTH_OCTETS : SIG_LENGTH_OCTETS * 2]
    try:
        giftee_name = signed_reveal_message[SIG_LENGTH_OCTETS * 2 :].decode("utf-8")
    except UnicodeDecodeError:
        raise ShouldRetry(f"{name} : Given giftee name isn't valid")

    index_giftee = check_pki_in_list(name, pseudo_public_key, anonimous_pki)
    if index_giftee == len(PARTICIPANTS) - 1:
        index_giftee = 0
    else:
        index_giftee += 1

    giftee_pseudo_public_key = load_rsa_public_key(name, anonimous_pki[index_giftee])

    try:
        id_public_keys[giftee_name].verify(
            in_msg_signed_id,
            seed.encode("utf-8") + canonical(giftee_pseudo_public_key),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except KeyError:
        raise ShouldRetry(
            f"{name} : Selected giftee_name does not match to any valid name"
        )
    except InvalidSignature:
        raise ShouldRetry(f"{name} : giftee_name didn't use his valid id key")

    try:
        giftee_pseudo_public_key.verify(
            in_msg_signed,
            bytearray(f"{giftee_name}", "utf-8") + canonical(giftee_pseudo_public_key),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature:
        raise ShouldRetry(f"{name} : Wrong giftee pki signed")

    return giftee_name


def worker(name: str, inbox: Inbox, boxes: dict[str, Queue]) -> None:
    """boites[i] est la file de réception (inbox) du process i."""
    rng = random.SystemRandom()

    # Étape 0
    id_private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT, key_size=KEY_SIZE
    )
    id_public_key = id_private_key.public_key()
    id_public_keys = exchanges_public_keys(id_public_key, name, boxes, inbox)

    # Étape 1
    pseudo_private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pseudo_public_key = pseudo_private_key.public_key()
    onion = onioning(id_public_keys, pseudo_public_key)
    sorted_participants = sorted(PARTICIPANTS)

    ## Envoi de l'onion
    send(boxes, sorted_participants[-1], "onion_in", name, onion)
    if name == sorted_participants[-1]:
        onions_recu = list(inbox.gather("onion_in").values())
    else:
        expected = sorted_participants[sorted_participants.index(name) + 1]
        sender, onions_recu = inbox.get("onion_chain")
        if sender != expected:
            raise ShouldRetry(
                f"{name} : onion_chain received from {sender}, waited from {expected}"
            )
        if not isinstance(onions_recu, list):
            raise ShouldRetry(f"{name} : onion_chain not correct (sended by {sender})")

    rng.shuffle(onions_recu)
    onion_to_send = unonioning(name, id_private_key, onions_recu)

    if name != sorted_participants[0]:
        prev = sorted_participants[sorted_participants.index(name) - 1]
        send(boxes, prev, "onion_chain", name, onion_to_send)
    else:
        send_to_all("onion_final", onion_to_send, name, boxes, inbox, wait_get=False)

    sender, onion_decrypted = inbox.get("onion_final")
    if sender != sorted_participants[0]:
        raise ShouldRetry(f"{name} : onion_final sended by {sender}")
    # Alice est seule à diffuser la liste finale : c'est l'endroit où elle
    # pourrait envoyer une liste différente à chacun.
    inbox.echo_check("onion_final", onion_decrypted)

    anonimous_pki = [onion_part.get("value", None) for onion_part in onion_decrypted]
    check_pki_in_list(name, pseudo_public_key, anonimous_pki)

    # Étape 2
    rand_num = os.urandom(32)
    hashed_line = hashlib.sha256(rand_num).hexdigest()
    hash_dict = send_to_all("hash_share", hashed_line, name, boxes, inbox)
    rand_num_dict = send_to_all("hash_check", rand_num, name, boxes, inbox)
    check_rand_hashed_in_list(name, hash_dict, rand_num_dict)
    rand_num_list = [
        str(int.from_bytes(rand_value, byteorder="big"))
        for rand_value in rand_num_dict.values()
    ]
    rand_num_list = sorted(
        rand_num_list, key=lambda x: hashlib.sha256(x.encode("utf-8")).hexdigest()
    )

    seed = "".join(rand_num_list)

    # Étape 3
    random.Random(seed).shuffle(anonimous_pki)
    gifter_index = get_gifter_index(name, pseudo_public_key, anonimous_pki)
    gifter_key = load_rsa_public_key(name, anonimous_pki[gifter_index])

    # Étape 4
    reveal_msg = prepare_reveal_msg(
        name, seed, gifter_key, id_private_key, pseudo_private_key, pseudo_public_key
    )
    list_reveal_msg = send_to_all("reveal", reveal_msg, name, boxes, inbox)

    probable_giftee_name, reveal_msg = get_reveal_message(
        list_reveal_msg, name, pseudo_private_key
    )
    giftee_name = verify_giftee(
        name, seed, reveal_msg, id_public_keys, anonimous_pki, pseudo_public_key
    )

    if probable_giftee_name != giftee_name:
        raise ShouldRetry(
            f"{name} : Annonced name does not coresspond to the signed name"
        )

    inbox.echo_check("final_reveal", "OK")

    print(f"{name} must gift something to {giftee_name}")


def worker_input(name: str, boxes: dict[str, Queue]) -> None:
    inbox = Inbox(boxes[name], name, boxes)
    try:
        worker(name, inbox, boxes)
    except Aborted as e:
        reason = f"Sender : {e.sender}, Reason : {e.reason}"
        print(f"{name} : aborted draw ({e})")
    except Exception as e:
        reason = f"{type(e).__name__}: {e}"
        print(f"{name} : aborted draw ({reason})")
    else:
        return
    for to in boxes:
        if to != name:
            send(boxes, to, ABORT_STEP, name, reason)


if __name__ == "__main__":
    boites = {participant: Queue() for participant in PARTICIPANTS}
    process = [
        Process(target=worker_input, args=(participant, boites))
        for participant in PARTICIPANTS
    ]

    for p in process:
        p.start()
    for p in process:
        p.join()
