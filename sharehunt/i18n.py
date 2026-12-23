"""UI language: English source, Turkish dictionary. Technical terms are not translated.

t(s) is called at display time: if the language is Turkish it returns the
translation, falling back to the English source when it is not in the
dictionary. That way untranslated text still shows up intact.
"""

LANGUAGES = ("Türkçe", "English")
ACTIVE = "Türkçe"


def set_language(name):
    global ACTIVE
    ACTIVE = name if name in LANGUAGES else "Türkçe"


def t(s):
    if ACTIVE == "Türkçe":
        return _TR.get(s, s)
    return s


_TR = {
    # Window and menu
    "Share Scanner": "Paylaşım tarayıcı",
    "File": "Dosya",
    "Settings": "Seçenekler",
    "Help": "Yardım",
    "Load targets from file…": "Hedefleri dosyadan al…",
    "Export…": "Dışa aktar…",
    "Quit": "Çık",
    "Settings…": "Seçenekler…",
    "Credentials…": "Kimlik bilgileri…",
    "About": "Hakkında",
    # Toolbar
    "IP range": "IP aralığı",
    "Load targets from file": "Hedefleri dosyadan al",
    "Start scan": "Taramayı başlat",
    "Stop": "Durdur",
    "Credentials": "Kimlik bilgileri",
    "Export": "Dışa aktar",
    # Filter
    "Toggle protocol filters": "Protokol filtrelerini aç/kapat",
    "Protocols": "Protokoller",
    "Only accessible": "Sadece erişilebilir",
    "Collapse all": "Tümünü daralt",
    "Expand all": "Tümünü genişlet",
    "Collapse machines": "Makineleri daralt",
    "Collapse subnets": "Alt ağları daralt",
    # Columns
    "IP address / share": "IP adresi / paylaşım",
    "Name": "Ad",
    "Service": "Servis",
    "Access": "Erişim",
    # Row actions
    "Open in file manager": "Dosya yöneticisinde aç",
    "Copy address": "Adresi kopyala",
    "Copy command": "Komutu kopyala",
    "Open in remote desktop": "Uzak masaüstünde aç",
    "Open in browser": "Tarayıcıda aç",
    # Status bar
    "Ready — enter an IP range and start a scan": "Hazır — bir IP aralığı girip taramayı başlatın",
    "Enter a valid IP, subnet or range": "Geçerli bir IP, subnet veya aralık yaz",
    "Stopping…": "Durduruluyor…",
    "No resolvable targets: ": "Çözülebilen hedef yok: ",
    "Scanning: ": "Taranıyor: ",
    "hosts": "makine",
    "responded": "yanıt verdi",
    "Scan finished": "Tarama bitti",
    "Scan stopped": "Tarama durduruldu",
    "hosts returned results": "makinede sonuç bulundu",
    "names unresolved": "ad çözülemedi",
    "targets ready": "hedef hazır",
    "invalid entries": "hatalı girdi",
    "line": "satır",
    "This service can't be opened here; copy the command and use it in a terminal":
        "Bu servis buradan açılmaz, komutu kopyalayıp terminalde kullan",
    "Couldn't open: ": "Açılamadı: ",
    "Copied: ": "Kopyalandı: ",
    "Exported: ": "Dışa aktarıldı: ",
    "Export failed: ": "Dışa aktarılamadı: ",
    "Couldn't read file: ": "Dosya okunamadı: ",
    "Settings saved": "Seçenekler kaydedildi",
    "Couldn't save settings: ": "Seçenekler kaydedilemedi: ",
    # Summary (kind words)
    "share": "paylaşım",
    "web": "web",
    "service": "servis",
    # Access texts (scan engine)
    "Read": "Okuma",
    "Denied": "Reddedildi",
    "Public": "Herkese açık",
    "Anonymous": "Anonim",
    "Responding": "Yanıt veriyor",
    "Open directory": "Açık dizin",
    "Login page": "Giriş sayfası",
    "WebDAV open": "WebDAV açık",
    "Account required": "Hesap gerekli",
    "Listing failed": "Liste alınamadı",
    "No exports": "Export yok",
    "Session required": "Oturum gerekli",
    "Port open (smbclient missing)": "Port açık (smbclient yok)",
    "Port open (showmount missing)": "Port açık (showmount yok)",
    "Login: ": "Giriş: ",
    "Password required": "Parola gerekli",
    "No password": "Parolasız",
    "NLA required": "NLA zorunlu",
    "TLS, no NLA": "TLS, NLA yok",
    "Unencrypted RDP": "Şifresiz RDP",
    "Authentication required": "Kimlik doğrulama gerekli",
    "No-auth access": "Kimliksiz erişim",
    "Anonymous bind denied": "Anonim bind kapalı",
    "Listable": "Listelenebilir",
    "Encrypted (FTPS)": "Şifreli (FTPS)",
    "Anonymous listing": "Anonim listelenebilir",
    "Access denied": "Erişim reddedildi",
    "File readable": "Dosya okunabilir",
    "Open relay": "Hesapsız gönderime açık",
    "STLS supported": "STLS destekli",
    "STARTTLS supported": "STARTTLS destekli",
    "Target open (no CHAP)": "Hedef açık (CHAP yok)",
    "Guest access": "Misafir erişimi",
    "Public bucket": "Herkese açık kova",
    "Anonymous bind": "Anonim bind açık",
    "No-password screen": "Parolasız ekran",
    "Open banner": "Açık banner",
    "Readable via public": "public ile okunuyor",
    "Readable via community": "Topluluk adıyla okunuyor",
    "Negotiate; Basic off": "Negotiate; Basic kapalı",
    "Limited to 10.0.0.5": "10.0.0.5 ile sınırlı",
    # Settings window
    "Default": "Varsayılan",
    "Cancel": "Vazgeç",
    "OK": "Tamam",
    "Enable {} scan": "{} taramasını etkinleştir",
    "{} (off)": "{} (kapalı)",
    "{} reset to default": "{} varsayılana döndü",
    "Fix the ports to see coverage.": "Portları düzeltince kapsam görünür.",
    # Group headings
    "Scan": "Tarama",
    "Results": "Sonuçlar",
    "Connection": "Bağlantı",
    "Session": "Oturum",
    "Checks": "Kontroller",
    "Windows compatibility": "Windows uyumluluğu",
    "Ports (blank = not scanned)": "Portlar (boş bırakılan taranmaz)",
    "Community strings (try)": "Topluluk adları (dene)",
    # Category heading
    "General": "Genel",
    "Interface": "Arayüz",
    # Field labels
    "Hosts scanned at once": "Aynı anda taranan makine",
    "Ports scanned at once (total)": "Aynı anda taranan port (toplam)",
    "Ping sweep first (skip hosts that don't respond)": "Önce ping taraması (yanıt vermeyeni atla)",
    "Show hosts with no shares": "Paylaşımı olmayan makineleri göster",
    "Export format": "Dışa aktarma biçimi",
    "Ports": "Portlar",
    "Timeout (s)": "Bekleme (sn)",
    "Retries": "Yeniden deneme",
    "Windows versions": "Windows sürümleri",
    "Protection": "Koruma",
    "Provided account": "Verilen hesap",
    "Guest": "Misafir",
    "Show admin shares (C$, ADMIN$)": "Yönetim paylaşımlarını göster (C$, ADMIN$)",
    "Show printers": "Yazıcıları göster",
    "Show restricted exports": "Kısıtlı exportları göster",
    "Highlight public exports": "Herkese açık exportları vurgula",
    "Report FTPS servers (990)": "FTPS sunucularını bildir (990)",
    "Anonymous login": "Anonim giriş",
    "Passive mode": "Pasif mod",
    "HTTP ports": "HTTP portları",
    "HTTPS ports": "HTTPS portları",
    "Page title and server name": "Sayfa başlığı ve sunucu adı",
    "Open directory listing": "Açık dizin listesi",
    "WebDAV support": "WebDAV desteği",
    "Continue on invalid certificate": "Geçersiz sertifikada devam et",
    "List modules visible without an account": "Hesapsız görülebilen modülleri listele",
    "List folders with the provided account": "Verilen hesapla klasörleri listele",
    "Ask for other SQL Server instances (UDP 1434)": "SQL Server'ın diğer örneklerini sor (UDP 1434)",
    "Report password-less access (MongoDB, Redis, Elasticsearch)":
        "Parolasız erişimi bildir (MongoDB, Redis, Elasticsearch)",
    "SMTP ports": "SMTP portları",
    "SMTPS ports": "SMTPS portları",
    "Show server name and version": "Sunucu adı ve sürümünü göster",
    "Show STARTTLS support": "STARTTLS desteğini göster",
    "Try relaying without an account (sends no email, leaves a trace)":
        "Hesapsız gönderime izni dene (e-posta göndermez, iz bırakır)",
    "POP3 ports": "POP3 portları",
    "POP3S ports": "POP3S portları",
    "Show STLS support": "STLS desteğini göster",
    "IMAP ports": "IMAP portları",
    "IMAPS ports": "IMAPS portları",
    "LDAP ports": "LDAP portları",
    "LDAPS ports": "LDAPS portları",
    "Try anonymous bind": "Anonim bind dene",
    "Read base DN and naming contexts": "Base DN ve naming context'leri oku",
    "Server and domain info": "Sunucu ve etki alanı bilgisi",
    "Report password-less screens": "Parolasız ekranları bildir",
    "Show authentication type": "Kimlik doğrulama türünü göster",
    "Show whether NLA is required": "NLA zorunlu mu göster",
    "Read host name from certificate": "Makine adını sertifikadan oku",
    "HTTP port": "HTTP portu",
    "HTTPS port": "HTTPS portu",
    "Supported authentication methods": "Desteklenen kimlik doğrulama yöntemleri",
    "Ports (UDP)": "Portlar (UDP)",
    "Show greeting (banner) text": "Karşılama (banner) metnini göster",
    "Read device name and description (sysDescr)": "Cihaz adı ve açıklamasını (sysDescr) oku",
    "Request target list (sendtargets)": "Hedef listesini (sendtargets) iste",
    "Also show targets requiring CHAP": "CHAP isteyen hedefleri de göster",
    "Try guest (anonymous) volumes": "Misafir (anonim) birimleri dene",
    "Show volume list": "Birim listesini göster",
    "List public buckets": "Herkese açık kovaları listele",
    "Also try over HTTPS": "HTTPS üzerinden de dene",
    "Try common file names (leaves a trace)": "Yaygın dosya adlarını dene (iz bırakır)",
    # SMB coverage options
    "All (SMB1 - 3.1.1)": "Tümü (SMB1 - 3.1.1)",
    "2008 and later (SMB 2.0+)": "2008 ve sonrası (SMB 2.0+)",
    "2012 and later (SMB 3.0+)": "2012 ve sonrası (SMB 3.0+)",
    "2016 and later (SMB 3.1.1)": "2016 ve sonrası (SMB 3.1.1)",
    "Automatic": "Otomatik",
    "Signing required": "İmzalama zorunlu",
    "Encryption required": "Şifreleme zorunlu",
    # SMB coverage sentences
    "445 and 139 not listed: standard Windows servers won't be found.":
        "445 ve 139 listede yok: standart Windows sunucuları bulunmaz.",
    "Skipped: ": "Atlanır: ",
    "Servers that don't support or disable signing are skipped.":
        "İmzalamayı desteklemeyen veya kapatan sunucular atlanır.",
    "Without 139, legacy NetBIOS-only servers are skipped.":
        "139 olmadan yalnızca NetBIOS kullanan eski sunucular atlanır.",
    "Without 445, servers with NetBIOS off are skipped.":
        "445 olmadan NetBIOS'u kapalı sunucular atlanır.",
    "All covered: from XP / Server 2003 to Windows 11 / Server 2025.":
        "Hepsi kapsanıyor: XP / Server 2003'ten Windows 11 / Server 2025'e.",
    # Credentials window
    "Shared account": "Ortak hesap",
    "Clear all": "Tümünü temizle",
    "Username": "Kullanıcı",
    "Password": "Parola",
    "Key passphrase or password": "Anahtar parolası veya parola",
    "Domain": "Etki alanı",
    "Authentication": "Kimlik doğrulama",
    "Private key": "Özel anahtar",
    "Optional": "İsteğe bağlı",
    "Account": "Hesap",
    "For {}": "{} için",
    "Select key file": "Anahtar dosyası seç",
    "Select private key": "Özel anahtar seç",
    "Used only on protocols set to \"Shared account\". Initially that is SMB only.":
        "Yalnızca \"Ortak hesap\" seçili protokollerde kullanılır. Başlangıçta bu sadece SMB'dir.",
    "Passwords aren't saved to disk; they're cleared when the app closes.":
        "Parolalar diske kaydedilmez, uygulama kapanınca silinir.",
    "{} scanning is off in Settings.": "{} taraması Seçenekler'de kapalı.",
    "Use of the provided account is off in Settings.": "Seçenekler'de verilen hesabın kullanımı kapalı.",
    "All will be cleared on OK": "Tamam deyince hepsi silinir",
    "No account": "Hesapsız",
    "Custom account": "Özel hesap",
    "Kerberos only": "Yalnızca Kerberos",
    "NTLMv2 only": "Yalnızca NTLMv2",
    "When without an account, the guest and anonymous settings in Settings apply.":
        "Hesapsızken Seçenekler'deki misafir ve anonim ayarları geçerlidir.",
    "FTP sends the password unencrypted.": "FTP parolayı şifrelemeden gönderir.",
    "The account is sent to every web server found; over HTTP it's unencrypted.":
        "Hesap, bulunan her web sunucusuna gönderilir; HTTP'de şifresizdir.",
    "Used only on modules that require a password.": "Yalnızca parola isteyen modüllerde kullanılır.",
    "The account is tried on every SSH server found.": "Hesap, bulunan her SSH sunucusunda denenir.",
    "enter a username or choose no account": "kullanıcı adı yaz veya hesapsız seç",
    "shared account is empty": "ortak hesap boş",
    "Accounts: ": "Hesaplar: ",
    "No account, anonymous will be tried": "Hesap yok, anonim denenecek",
    # parse_ports error
    "enter valid comma-separated ports": "virgülle ayrılmış geçerli portlar yaz",
    # File choosers
    "Select target file": "Hedef dosyası seç",
    "Text files": "Metin dosyaları",
    # About
    "Finds open shares on the internal network. Use only on networks you're authorized to test.":
        "İç ağdaki açık paylaşımları bulur. Yalnızca yetkili olduğun ağlarda kullan.",
}
