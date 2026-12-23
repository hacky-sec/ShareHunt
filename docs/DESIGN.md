# Paylaşım tarayıcı: tasarım notları

Durum: ana ekran ve Seçenekler onaylandı; ikisi de örnek veriyle yazıldı.
Tarama motoru yazılmadı.

## Amaç

Yetkili iç testlerde açık kalmış SMB, NFS ve FTP paylaşımlarını tek pencerede
görmek. Ubuntu'da kendi penceresiyle çalışan masaüstü uygulaması; tarayıcıda
çalışmaz.

## Yaklaşımlar

- **Seçilen: GTK4/libadwaita masaüstü uygulaması.** Ubuntu'da yerel görünür.
- Terminal arayüzü: SSH üzerinden de çalışır, ama istenen pencere hissini vermez.
- Web arayüzü: kullanıcı tarayıcıda çalışmasını istemedi.

## Ana ekran (onaylandı)

SoftPerfect Network Scanner düzeni, yukarıdan aşağıya:

1. Menü: Dosya, Seçenekler, Yardım
2. IP aralığı alanı, taramayı başlat, kimlik bilgileri, dışa aktar
3. Filtreler: SMB, NFS, FTP, sadece erişilebilir; tümünü daralt/genişlet
4. Ağaç tablo: makine satırı, altında paylaşımları. Sütunlar: IP/paylaşım, ad,
   servis, erişim
5. Durum çubuğu: durum, makine ve paylaşım sayısı

Her paylaşım satırının sağında üç simge durur: dosya yöneticisinde aç, adresi
kopyala, komutu kopyala. Bunlar için altta ayrı bir alan yoktur.

## Hedefleri dosyadan alma

İstenen:

- `.txt` dosyasından hedef okunur.
- Tek IP ve subnet desteklenir: `10.0.0.5`, `10.0.0.0/24`
- Hedefler alt alta veya virgülle ayrılmış olabilir, ikisi karışık da olabilir.

Öneri (kullanıcı düzeltebilir):

- Noktalı virgül, boşluk ve sekme de ayırıcı sayılır.
- Aralık da kabul edilir: `10.0.5.10-50`
- Boş satırlar ve `#` ile başlayan açıklamalar atlanır.
- Tekrar eden hedefler bir kez alınır.
- Geçersiz girdi dosyanın tamamını reddettirmez; satır numarasıyla gösterilir,
  geçerli olanlar yüklenir.
- IP aralığı alanı da aynı kurallarla okunur.
- Alanın yanında bir dosya simgesi olur. Seçimden sonra dosya adı ve hedef
  sayısı gösterilir; tarama kendiliğinden başlamaz.

Örnek:

```
# merkez ofis
10.0.0.0/24
10.0.1.5, 10.0.1.6
10.0.5.10-50
```

## Seçenekler penceresi (onaylandı)

SoftPerfect Network Scanner tarzı klasik pencere: solda kategori listesi, sağda
sık yerleşimli gruplar, altta Varsayılan, Vazgeç, Tamam. Kapsam kartı yoktur.

- Genel: aynı anda taranan makine (32), ping'e yanıt vermeyenleri de dene
  (açık), paylaşımı olmayan makineleri göster (kapalı), dışa aktarma biçimi (CSV)
- SMB, varsayılanlar en geniş uyumluluğa göre:
  - Portlar: 445 ve 139, eklenebilir. Sırayla denenir, aynı paylaşım iki kez
    listelenmez.
  - Windows sürümleri: Tümü (varsayılan, SMB1 - 3.1.1), 2008+, 2012+, 2016+. Üst
    sınır hep en yenidir. Kapsamı daraltan ayarlar pencerede yazılır. Önce SMB 2.0-3.1.1, yalnızca anlaşma olmazsa SMB1 denenir.
  - Koruma: otomatik (varsayılan), imzalama zorunlu, şifreleme zorunlu
  - Oturum: verilen hesap, misafir, anonim. Verilen hesap makine başına bir kez
    denenir.
  - Bekleme 5 sn, yanıtsız bağlantıyı yeniden deneme 1
  - Yönetim paylaşımları (açık), yazıcılar (kapalı)
  - NTLMv1 sunulmaz.
- NFS: portlar 111 ve 2049, bekleme 5 sn, yeniden deneme 1, kısıtlı exportları
  göster (açık), herkese açık olanları vurgula (açık)
- FTP: portlar 21 ve 2121, FTPS'i bildir (990, açık), anonim giriş (açık), pasif
  mod (açık), bekleme 5 sn, yeniden deneme 1

Kimlik bilgileri ana ekrandaki anahtar simgesindedir; parola diske yazılmaz.

## Ek protokoller (HTTP/HTTPS istendi, diğerleri öneri)

- HTTP/HTTPS: portlar 80, 8080, 8000 ve 443, 8443. Sayfa başlığı ve sunucu
  adı, açık dizin listesi, WebDAV desteği. Geçersiz sertifika taramayı durdurmaz.
- rsync (873): hesapsız görülebilen modüllerin listesi. Varsayılan açık.
- SFTP (22): SSH sunucusunu bildirir; klasörler yalnızca verilen hesapla
  listelenir. Varsayılan kapalı.
- Sonraki sürüm adayları: iSCSI (3260), AFP (548), TFTP (UDP 69), S3/MinIO (9000)

Ana ekrandaki filtreler açık olan protokollere göre genişler.

Web satırları (onaylandı): her port ayrı satırdır ve port ile başlığı gösterir.
HTTP filtresi HTTPS'i kapsar. Giriş sayfaları paylaşım sayılmaz, sayaç
"4 paylaşım, 2 web" biçimindedir ve "sadece erişilebilir" bunları gizler. Aç
simgesi web satırlarında tarayıcıyı açar.

## Veritabanı ve RDP (kullanıcı istedi)

- DB: SQL Server 1433, MySQL 3306, PostgreSQL 5432, Oracle 1521, MongoDB 27017,
  Redis 6379, Elasticsearch 9200. Boş bırakılan port taranmaz. SQL Server'ın
  diğer örnekleri UDP 1434'ten sorulur.
- RDP: 3389; NLA durumu ve sertifikadaki makine adı.
- Yalnızca bildirilir: hesapla giriş veya varsayılan parola denenmez.
  MongoDB, Redis ve Elasticsearch'te parolasız erişim gösterilir.
- Paylaşım sayılmaz; sayaçta "servis" olarak görünür.

## Tüm protokoller (kullanıcı hepsini istedi)

Eklenenler: iSCSI 3260, AFP 548, S3/MinIO 9000-9001, TFTP 69, LDAP 389/636 +
Global Catalog, VNC 5900-5902, SNMP 161 (public/private/community/manager
denenir), Telnet 23, WinRM 5985/5986, POP3 110/995, IMAP 143/993.
AFP/S3/TFTP paylaşım sayılır; diğerleri "servis". SNMP topluluk adı ve TFTP
dosya adı denemeleri kullanıcının onayıyla açık. Ana ekran filtreleri çok
sayıda protokol için satır satır kaydırılan (FlowBox) düzene geçti.

## SMTP (onaylandı)

- Portlar 25, 587 ve SMTPS 465; sunucu adı, sürüm, STARTTLS desteği.
- Hesapsız gönderim (open relay) kontrolü varsayılan kapalıdır; e-posta
  göndermeden bağlantıyı kapatır.
- Kullanıcı adı tahmini, parola denemesi ve gerçek gönderim yoktur.
- Sayaçta "servis" sayılır.

## Kimlik bilgileri (protokol bazlı)

- Bir ortak hesap ve her protokol için kip: hesapsız, ortak hesap, özel hesap.
- Varsayılan: SMB ortak hesap, diğerleri hesapsız. Ortak parola kendiliğinden
  şifresiz protokollere veya her web/SSH sunucusuna gönderilmez.
- SMB'de etki alanı ve kimlik doğrulama türü, SFTP'de özel anahtar dosyası var.
- NFS listede yok; showmount hesap kullanmaz.
- Hesaplar yalnızca bellekte durur.

## İlk sürüm dışında

- Paylaşımların içinde hassas dosya arama

## Araçlar (öneri, onay bekliyor)

Kullanıcı SMB için birden fazla araca izin verdi.

- SMB ana araç: `nxc` (1.5.1). Makine adı, Windows sürümü, imzalama, SMB1
  durumu, paylaşımlar ve okuma/yazma izni.
- SMB yedek ve doğrulama: `smbclient`. `nxc` yoksa ya da hata verirse; "komutu
  kopyala" da smbclient komutu verir.
- SMB sürüm ayrıntısı: `nmap` betikleri `smb-protocols`, `smb2-security-mode`
  (ikisi de "safe" kategorisinde). Yalnızca istenirse çalışır.
- NFS: `showmount`. FTP: `ftp`.

Kurallar:

- Yazma izni nxc'nin varsayılan ACL kontrolüyle belirlenir, hedefte dosya
  oluşturulmaz. `--file-write-check` kullanılmaz. Antivirüs veya kota engeli bu
  yöntemle görülmeyebilir.
- nxc başarılı hesapları kendi veritabanına yazar. Bu yüzden NXC_PATH geçici bir
  klasöre ayarlanır ve tarama bitince klasör silinir.
- nxc yönetici kontrolü `--no-admin-check` ile kapatılır; bu araca gerekmez.
- Bir hesap makine başına tek araçla bir kez denenir. nxc oturum açma hatası
  verirse smbclient aynı hesabı yeniden denemez.
- Port, sürüm, koruma ve Kerberos ayarlarının smbclient karşılığı var. nxc'de
  port, SMB1'i kapatma ve Kerberos var; en düşük/en yüksek sürüm ve koruma
  seçeneği doğrulanmadı. SMB1 dışında bir en eski sürüm veya zorunlu koruma seçilirse smbclient
  kullanılır.

## Kapsam (öneri, onay bekliyor)

- "Liste alınamadı" ayrı bir durumdur: port açık ama paylaşım listesi
  alınamadı. "Paylaşımı olmayan makineleri göster" kapalıyken de görünür.
- NFS için 111 ve 2049 ayrı kontrol edilir; yalnızca 2049 açıksa "NFSv4
  olabilir, liste alınamadı" yazılır.
- FTP de birden fazla port destekler: 21 ve 2121. 990 (FTPS) açıksa yalnızca
  bildirilir.
- Yanıt vermeyen bağlantı bir kez daha denenir (ayar: 0-3, varsayılan 1).
  Oturum açma hatası yeniden denenmez.
- Hedeflerde makine adı da kabul edilir.
- Tarama sonunda özet: taranan, yanıt veren, listesi alınamayan makine sayısı.
- İlk sürüm dışında: IPv6, QUIC üzerinden SMB, FTPS listeleme.

## Durum (2026-12-23)

Tarama motoru v1 yazıldı ve localhost'ta uçtan uca doğrulandı (HTTP açık dizin,
FTP anonim, telnet banner; iş parçacıkları, canlı sonuç, başlat/durdur). 48 test
geçiyor. Gerçek bir ağ taranmadı.

Sonraki adımlar: TR/EN dil seçeneği (terimler korunur); nxc ile SMB derinleştirme;
SNMP/TFTP (UDP) ve rsync/LDAP/S3 derin sorgulama; ping ön elemesi; .deb paketi.

## Tarama motoru — kararlarım (kullanıcı uykuda, hepsini onayladı)

Kullanıcı tüm kararları önceden onayladı. Gerçek bir ağ taranmadı; motor yalnızca
localhost (127.0.0.1) üzerinde doğrulandı.

- Eş zamanlılık: thread havuzu (ThreadPoolExecutor), işçi sayısı = Genel > eş zamanlı.
  GTK'ya sonuçlar GLib.idle_add ile aktarılır.
- Keşif: her IP'nin seçili portlarına TCP connect. Ping ön elemesi v1'de yok
  (pingsiz varsayılan açık olduğu için zaten tüm makineler denenir).
- SMB: v1'de smbclient (liste + salt okuma testi). Hedefe YAZILMAZ; erişim
  "Okuma" veya "Reddedildi" olarak gösterilir, "yazma" iddia edilmez. nxc
  entegrasyonu sonraki sürüme bırakıldı (kendi veritabanına yazması ve yavaş
  açılışı nedeniyle v1'de tercih edilmedi).
- NFS: showmount -e. FTP: ftplib ile anonim + (varsa) hesapla giriş, kök listesi.
- HTTP/HTTPS: urllib ile başlık, Server başlığı, açık dizin ve WebDAV (OPTIONS).
  Yönlendirme izlenmez; User-Agent sabit "sharehunt" (kişisel veri yok).
- SMTP/POP3/IMAP/Telnet: karşılama (banner) okunur.
- Diğer servisler (RDP, VNC, LDAP, WinRM, iSCSI, AFP, S3, rsync, SFTP, DB'ler):
  v1'de "port açık / yanıt veriyor" olarak bildirilir; derin sorgulama sonraki
  sürüm. SNMP ve TFTP (UDP) v1'de atlanır (araç/derinlik sonraki sürüm).
- Hesap kilitlenmesini önlemek için her hesap makine başına bir kez denenir.
  Parola diske yazılmaz.
- Güvenlik: yalnızca localhost'ta doğrulandı; araç yetkili iç testler içindir.


## Dil seçeneği (TR/EN) — 2026-12-23

sharehunt/dil.py: Türkçe kaynak, İngilizce sözlük. C(tr) görüntüleme
sırasında çevirir; sözlükte olmayan metin (teknik terimler: SMB, NFS, public,
WinRM… ve dinamik parçalar) olduğu gibi kalır. Dil Ayarlar > Genel > Arayüz'den
seçilir, ayarlar.json'a yazılır ve anında uygulanır (ana pencere _insa() ile
yeniden kurulur; sonuçlar korunur). Alt pencereler açılışta güncel dili alır.
56 test geçiyor. Sonraki: .deb paketi.
