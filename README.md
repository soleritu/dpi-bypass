# dpi-bypass

Discord, Roblox gibi engelli sitelere VPN'siz girmek için küçük bir DPI aşma programı. Windows'ta saatin
yanında, Linux'ta systemd servisi olarak çalışır. Sürücü kurmaz, Windows'ta yönetici izni istemez.

![Sağ tık menüsü](docs/menu.png)

## Nasıl çalışır?

HTTPS bağlantısının ilk paketinde girdiğiniz sitenin adı açıkça yazar. Servis sağlayıcınız engelli bir
site adı görünce bağlantıyı keser. DNS değiştirmenin tek başına yetmemesi bu yüzden.

dpi-bypass bağlantılarınızı bilgisayarınızda çalışan küçük bir proxy'den geçirir. Site normal
açılıyorsa hiçbir şeye karışmaz. Bağlantı kesilirse ya da 1 saniye cevap gelmezse ilk paketi, site adı
ortadan bölünecek şekilde parçalara (TLS kayıtlarına) ayırıp tekrar dener. Sağlayıcı adı okuyamaz, site
açılır. Sağlayıcının verdiği sahte DNS cevaplarını da şifreli DNS ile aşar.

## Windows

1. [Releases](../../releases) sayfasından `dpi-bypass.exe` dosyasını indirip kalıcı bir klasöre koyun.
2. Açın. Saatin yanında yeşil bir yuvarlak çıkar, göremezseniz `^` okuna tıklayın. SmartScreen uyarırsa
   **Ek bilgi > Yine de çalıştır** deyin, exe imzalı değil.
3. Discord açıksa tamamen kapatıp yeniden açın.

Simgeye sağ tıklayınca:

- **Enabled:** Açar, kapatır. Çift tıklamak da aynı işi görür.
- **Start with Windows:** Bilgisayar açılınca kendiliğinden başlar.
- **Quit:** Proxy ayarınızı eski haline getirip çıkar.

Exe'yi kendiniz derlemek isterseniz `windows\build.bat` dosyasını çalıştırmanız yeterli.

## Linux

systemd, nftables ve Python 3.9 veya üstü gerekir.

```sh
git clone https://github.com/soleritu/dpi-bypass.git
cd dpi-bypass/linux
sudo ./install.sh              # kurar ve başlatır
sudo ./install.sh uninstall    # kaldırır
```

Açıp kapatmak için `sudo systemctl start dpi-bypass` ve `sudo systemctl stop dpi-bypass`, loglar için
`journalctl -u dpi-bypass`.

## Bilmeniz gerekenler

- VPN değildir. IP adresiniz değişmez, sağlayıcınız hangi sunuculara bağlandığınızı yine görür.
- Trafiğinizin şifresini çözmez, girdiğiniz siteleri kaydetmez.
- Windows'ta girdiğiniz sitelerin adları DNS için Cloudflare'e, ona ulaşılamazsa Google'a sorulur.
- Windows'ta sistemin proxy ayarını değiştirir. Program çökse bile ayar eski haline döner. Bunun için
  ikinci bir `dpi-bypass.exe` arkada bekler.
- Linux'ta `inet dpi_bypass` adında bir nftables tablosu ekler, servis durunca siler.
- Oyunlara ve anti-cheat'lere dokunmaz. Easy Anti-Cheat, BattlEye, FACEIT ve Riot sunucularına program
  açıkken de sorunsuz bağlanılıyor, ama oyunlar tek tek denenmedi.

## Artıları

- Ayar istemez, engelli siteyi kendisi anlar.
- Engelli olmayan sitelere karışmadığı için bankalar ve e-Devlet normal çalışır.
- Tek dosya, 34 KB. Kapatınca geride bir şey bırakmaz.
- İnternetinizi yavaşlatmaz.

## Eksileri

- Sadece HTTPS'te işe yarar. Discord'da sesli sohbet UDP kullanır, sağlayıcınız onu da engelliyorsa
  çözmez.
- Tek bir yöntem kullanır. Sizde çalışmazsa GoodbyeDPI, zapret veya ByeDPI'ı deneyin.
- Discord ve Roblox dışındaki engelli siteler ilk girişte 1 saniye kadar geç açılır.
- Windows'ta sistemin proxy ayarını kullanmayan programlarda ve Microsoft Store uygulamalarında işe yaramaz.
- Linux'ta Docker ve sanal makineleri kapsamaz.

## Sorun çıkarsa

- **Discord "Checking for updates" ekranında kalıyorsa** Discord'u tamamen kapatıp dpi-bypass açıkken
  yeniden başlatın. Olmazsa Discord'un son sürümünü kurun.
- **Quit dedikten sonra bir program bağlanamıyorsa** o programı yeniden başlatın.
- **Linux'ta site adı bulunamıyorsa** DNS'inizi `1.1.1.1` yapın.

Turkcell Superonline'da, Windows 11 ve Debian 13 ile denendi. Başka bir sağlayıcıda çalışmazsa
[issue açın](../../issues).

## Lisans

[MIT](LICENSE). Garanti verilmez, kullanım sorumluluğu size aittir. Discord ve Roblox ile bir ilgisi yoktur.
