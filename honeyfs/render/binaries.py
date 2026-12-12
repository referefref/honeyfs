"""Executable names and typical sizes (bytes) for stub binaries."""
from __future__ import annotations

# name: size on a glibc x86_64 distribution
USR_BIN = """
[ 51632|arch 35232|awk 133240|b2sum 47312|base32 35328|base64 35328|basename 35328|bash 1396520|cat 35280
chattr 14648|chcon 59912|chgrp 59912|chmod 55816|chown 59912|chrt 27104|cksum 100552|clear 14568|cmp 47432
comm 39424|cp 141824|csplit 51720|curl 260328|cut 43520|dash 125688|date 104960|dd 72424|df 88200|diff 158640
dir 138208|dircolors 47432|dirname 35328|du 100616|echo 35120|egrep 41|env 43648|expand 39424|expr 47464
factor 72520|false 31016|fallocate 31112|find 282088|flock 22912|fmt 39424|fold 39424|free 22912|getent 39184
getopt 22808|git 3832432|grep 186912|groups 35328|gunzip 2346|gzip 89840|head 43648|hostid 35328|hostname 22760
iconv 63696|id 39424|install 154952|ionice 14664|ipcs 31360|join 47432|journalctl 84112|kill 30952|last 30944
less 183136|link 35328|ln 63840|locale 59688|logger 35464|login 59976|logname 35328|ls 138208|lsblk 129216
lscpu 96808|lsof 168104|md5sum 43520|mesg 14648|mkdir 72232|mkfifo 39424|mknod 39424|mktemp 39424|more 47488
mount 55528|mountpoint 14720|mv 137728|namei 27104|nano 283144|nc 35408|netstat 155320|nice 35328|nl 43520
nohup 35328|nproc 35328|nslookup 133312|numfmt 63816|od 63912|openssl 1009064|passwd 59976|paste 35328
perl 3889728|pgrep 30968|pidof 22888|ping 76672|pinky 39424|pkill 30968|pmap 22928|pr 72392|printenv 35328
printf 51536|ps 137688|ptx 59912|pwd 35328|python3 5913032|readlink 43520|realpath 43520|renice 14648|rev 14648
rm 59912|rmdir 39424|rsync 551624|runcon 35328|scp 125688|script 55880|sed 112880|seq 47464|setsid 14648
sftp 133848|sh 125688|sha1sum 43520|sha224sum 47552|sha256sum 47552|sha384sum 51720|sha512sum 51720|shred 59912
shuf 43520|sleep 35328|sort 104984|split 55808|ss 145440|ssh 846952|ssh-add 293384|ssh-agent 281096
ssh-keygen 469912|ssh-keyscan 383624|stat 80232|stdbuf 47496|strace 2015080|stty 72328|su 55680|sudo 232416
sum 39424|sync 35328|systemctl 1015976|tac 39424|tail 59880|tar 450608|taskset 35720|tee 39424|telnet 101016
test 43520|timeout 39424|top 133824|touch 92960|tr 51664|true 31016|truncate 39424|tty 35328|tzselect 15078
umount 35336|uname 35328|uniq 43520|unlink 35328|unzip 186600|uptime 14648|users 35328|vdir 138208|vi 3730312
vim.basic 3730312|w 22992|watch 27144|wc 47432|wget 507440|whereis 31296|which 1123|who 51736|whoami 35328
xargs 76168|xxd 18712|yes 35328|zcat 1984|zip 211848|dig 133312|host 133312|crontab 47384|apt 18824
apt-get 51824|apt-cache 84248|dpkg 297072|dpkg-query 145632|ssh-copy-id 13342|tmux 1083368|htop 268952|jq 30816
"""

USR_SBIN = """
adduser 47568|agetty 51648|arp 59072|blkid 47392|chpasswd 55624|chroot 39424|cron 51472|depmod 170792
dhclient 3194488|e2fsck 372312|fdisk 125944|fsck 51520|getty 51648|groupadd 75880|halt 1015976|ifconfig 84984
init 98088|insmod 170792|ip 735032|iptables 101752|ldconfig 1001200|losetup 79560|lsmod 170792|mkfs 14648
mkfs.ext4 145392|mkswap 101800|modprobe 170792|nologin 14648|parted 94968|poweroff 1015976|reboot 1015976
rmmod 170792|route 67776|rsyslogd 864272|runlevel 1015976|service 9183|sfdisk 108440|shutdown 1015976
sshd 1257552|sysctl 31256|tcpdump 1261040|ufw 4945|useradd 147160|userdel 104520|usermod 114736|visudo 223048
chronyd 362416|swapoff 22984|swapon 39232|logrotate 96512|nft 22904|update-grub 64
"""


def parse(table: str) -> list[tuple[str, int]]:
    out = []
    for chunk in table.replace("\n", "|").split("|"):
        chunk = chunk.strip()
        if not chunk:
            continue
        name, size = chunk.split()
        out.append((name, int(size)))
    return out


BUSYBOX_APPLETS = (
    "ash cat chgrp chmod chown cp date dd df dmesg echo egrep false fgrep grep gunzip gzip hostname kill ln login ls "
    "mkdir mknod mount mv netstat nice pidof ping ps pwd rm rmdir sed sh sleep stty su sync tar touch true umount uname "
    "vi zcat"
).split()

BUSYBOX_USR_BIN = (
    "[ [[ awk basename bunzip2 bzcat clear cmp crontab cut diff dirname du env expr find free ftpget ftpput head "
    "hexdump id killall less logger md5sum mkfifo nc nohup nslookup od passwd printf readlink reset seq sha256sum "
    "sort tail tee telnet test tftp time top tr traceroute tty uniq unzip uptime wc wget which whoami xargs yes"
).split()

BUSYBOX_SBIN = "arp halt ifconfig init insmod klogd lsmod modprobe poweroff reboot rmmod route syslogd udhcpc".split()
