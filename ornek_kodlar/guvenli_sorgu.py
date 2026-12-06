import sqlite3

def kullanici_getir(veritabani_yolu: str, kullanici_adi: str):
    if not kullanici_adi or len(kullanici_adi) > 50:
        return None
    with sqlite3.connect(veritabani_yolu) as con:
        cur = con.execute(
            "SELECT id, username, role FROM users WHERE username = ?",
            (kullanici_adi,)
        )
        return cur.fetchone()
