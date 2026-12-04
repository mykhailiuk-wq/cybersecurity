from pathlib import Path
import lab7 as ucv

usb = Path("E:\\")
src = usb / "test_fresh.txt"
enc = usb / "test_fresh.txt.usbc"
dec = usb / "test_fresh_out.txt"

src.write_bytes(b"hello fresh test")
key = ucv.load_key_from_usb(usb)
print("Key prefix:", key[:8].hex())

ucv.aes_encrypt_file(src, enc, key)
print("Encrypted size:", enc.stat().st_size)

ucv.aes_decrypt_file(enc, dec, key)
print("Decrypted OK:", dec.read_bytes())