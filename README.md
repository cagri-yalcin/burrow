# 🕳️ Burrow

[![tests](https://img.shields.io/github/actions/workflow/status/cagri-yalcin/burrow/tests.yml?branch=main&label=tests&logo=github)](https://github.com/cagri-yalcin/burrow/actions/workflows/tests.yml)
![Rust](https://img.shields.io/badge/Rust-1.74%2B-B7410E?logo=rust&logoColor=white)
![dependencies](https://img.shields.io/badge/dependencies-none-success)
![license](https://img.shields.io/badge/license-MIT-blue)

**Finds data that is smuggled out of a network inside DNS lookups.** Give it a capture
from tcpdump or Wireshark; it names the client, the domain and the reasons.

![Burrow finds two hidden channels in a day of office traffic: a file leaving in the names of 150 lookups, and an idle tunnel that asks for a new name every 4.0 seconds](docs/demo.png)

*An invented office day of 141,254 packets with two real channels mixed in.*

## The idea

Almost every network lets DNS through, because without it nothing works. So the lookup
itself becomes the envelope: a program asks for `4f6e6365207570.evil.example`, the
question travels to whoever owns `evil.example`, and the text in front has left the
building. The answer can carry something back.

A normal lookup asks for the address of something. A tunnel gives itself away because

1. **no name is ever repeated:** a repeated question might be answered from a cache and never arrive,
2. **there is room in it:** long names, or long answers,
3. **the names do not look like names:** digits, or bytes no host name has,
4. **it adds up,** and
5. it often uses record types that carry more, such as TXT or NULL.

Each point gives a part of the score, and each is printed. From 70 on it says *tunnel*, from
50 on *suspicious*.

An open tunnel that carries nothing has none of the room. It is recognised by its
heartbeat: a new name, exactly every four seconds.

## Use it

Take the program from [Releases](https://github.com/cagri-yalcin/burrow/releases), or build
it with `cargo build --release`.

```console
$ sudo tcpdump -i any -w office.pcap port 53      # on a network you may record
$ burrow office.pcap
```

| | |
|---|---|
| `burrow a.pcap b.pcapng` | several files as one recording |
| `burrow --all FILE` | ordinary domains with their score too |
| `burrow --json FILE` | for another program |
| `burrow --fail-on 70 FILE` | exit code 1 from that score on |
| `tcpdump -w - … \| burrow -` | from a pipe; reports when it ends |

It sends nothing and asks nobody. About 930,000 packets take 0.7 seconds.

## How it is checked

**With real tunnels, on every push.** [`record_tunnels.sh`](scripts/record_tunnels.sh) builds
two separated networks on one machine and runs real tools between them. 60,000 random bytes
really go through every iodine and dns2tcp tunnel that is not idle, and the traffic is
recorded:

| | |
|---|---|
| [iodine](https://code.kryo.se/iodine/) with NULL, TXT, CNAME, MX, SRV and A records | 6 of 6 found |
| iodine, download only | found |
| iodine, open but idle | reported as suspicious |
| [dns2tcp](https://github.com/alex-sector/dns2tcp) with TXT and KEY records | 2 of 2 found |
| a few lines of shell that put 3,000 bytes into names | found |

**With traffic that must stay silent:**

| | |
|---|---|
| Real lookups of 228 well-known sites, package downloads and web pages | 23,784 messages, no alarm |
| Five days of an invented office of 83 clients, with block list lookups, random delivery network names, trackers and cloud ids | 1.15 million packets, no alarm |

The office was written by the same side as the detector, so it proves less than the real
lookups do.

**The reading itself:** number of questions, record types and different names agree with
Wireshark's `tshark` for all 276 client and domain pairs. 12,000 damaged captures do not
crash it. No `unsafe` code.

## What it does not find

- **DNS over HTTPS or TLS.** It is encrypted; a capture shows only a connection.
- **Little data.** Under about 3,000 bytes per client and domain it stays silent, because a
  few cloud names with long ids look the same. A password fits into that.
- **Fewer than 20 different names**, for the same reason.
- **Someone who knows these rules.** Short names made of words, asked slowly, are more like
  ordinary traffic the slower they get.
- Messages over TCP that are split over several packets, and fragmented UDP packets.
- Names built around UUIDs are called suspicious at most, with a note: cloud services
  use them, and so could an attacker.

A finding is a reason to look at who owns the domain and which program asked, not proof.
Some antivirus and mail products use DNS this way on purpose. Burrow says so for a few it
knows, but does not hide them.

## Türkçe özet

Burrow, bir ağ kaydına (pcap) bakıp **DNS sorgularının içine gizlenerek dışarı kaçırılan
veriyi** bulur: hangi bilgisayar, hangi alan adı, neden. Puanın her parçası gerekçesiyle
yazılır. Her gönderimde iodine ve dns2tcp gibi gerçek tünel araçları çalıştırılıp
trafikleri kaydedilir ve hepsinin bulunması beklenir; 228 gerçek siteye yapılan sorgularda
ise hiç alarm vermemesi gerekir. Şifreli DNS'i (DoH) ve 3.000 baytın altındaki sızıntıyı
göremez. Yalnızca kaydetmeye yetkiniz olan ağlarda kullanın.

## License

MIT. Built with the help of Claude (AI); every claim above is backed by a test or a
command you can run.
