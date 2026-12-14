import base64
import hashlib
import json
import os

MAX_FILE_SIZE = 256 * 1024   # Dosya boyutunu 256 KiB ile sınırlarız.

def encode_text(sender, text):  # Metin mesajını bu fonksiyonla hazırlarız.
    msg = { # Mesajı bir sözlük olarak oluştururuz.
        "type": "TEXT",
        "sender": sender,
        "content": text,
    }
    return json.dumps(msg).encode("utf-8")


def encode_file(sender, file_path): # Dosya mesajını bu fonksiyonla hazırlarız.
    if not os.path.isfile(file_path):  # Dosyanın var mı yok mu diye kontrol ederiz
        raise FileNotFoundError(f"Dosya bulunamadi: {file_path}")

    with open(file_path, "rb") as f:
        raw_bytes = f.read() # Dosyanın tamamını belleğe okuruz.

    if len(raw_bytes) > MAX_FILE_SIZE: # Dosya boyutunun sınırı aşıp aşmadığını kontrol ederiz.
        raise ValueError(f"Dosya cok buyuk ({len(raw_bytes)} byte). Limit: {MAX_FILE_SIZE} byte.")

    file_hash = hashlib.sha256(raw_bytes).hexdigest() # Dosyanın SHA-256 özetini onaltılık metin olarak hesaplarız.
    msg = { # Dosya mesajını bir sözlük olarak oluştururuz.
        "type": "FILE",
        "sender": sender,
        "filename": os.path.basename(file_path),
        "sha256": file_hash,
        "data_b64": base64.b64encode(raw_bytes).decode("ascii"),
    }
    return json.dumps(msg).encode("utf-8")  # Sözlüğü JSON'a çevirip UTF-8 baytları olarak döndürürüz.


def decode_message(raw_bytes):  # Gelen mesajı bu fonksiyonla çözeriz.
    try:
        msg = json.loads(raw_bytes.decode("utf-8")) # Byteları metne çevirip JSON olarak ayrıştırırız.
    except Exception as e:
        raise ValueError(f"Gecersiz JSON mesaji: {e}") # Hatayı açıklayıcı bir mesajla yeniden fırlatırız.

    if "type" not in msg: # Mesajda type alanının olup olmadığını kontrol ederiz.
        raise ValueError("Mesajda 'type' alani eksik.")
    return msg


def save_received_file(msg, out_dir="received_files"): # Gelen dosyayı bu fonksiyonla kaydederiz.
    os.makedirs(out_dir, exist_ok=True) # Hedef klasör yoksa oluştururuz.
    raw_bytes = base64.b64decode(msg["data_b64"]) # Base64 metnini tekrar baytlara çeviririz.
    actual_hash = hashlib.sha256(raw_bytes).hexdigest()  # Gelen verinin özetini hesaplarız.
    expected_hash = msg.get("sha256", "") # Mesajdaki özeti alırız yoksa boş metin kullanırız.

    out_path = os.path.join(out_dir, msg["filename"]) # Klasör ile dosya adını birleştiririz.
    with open(out_path, "wb") as f:
        f.write(raw_bytes)

    matched = (actual_hash == expected_hash) # İki özeti karşılaştırırız
    return out_path, len(raw_bytes), matched  # Dosya yolunu, boyutu ve eşleşme sonucunu döndürürüz.