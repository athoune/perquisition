## Code sur mesure

Regrouper les constantes dans un fichier YAML qui seront insérer dans le code

L'application est composée de modules que l'on peut choisir lors de la compilation de l'application. 


## Inside

### Systemd

```
systemctl list-units --type=service --state=running
```

### CPU

`cat /proc/cpuinfo`

Des fois, ça affiche les informations sur le processeur, des fois les détails pour chaque cores.

https://github.com/workhorsy/py-cpuinfo

### Distribution

`cat /etc/lsb-release`

### Steal

CPU steal

https://linuxvox.com/blog/accurately-calculating-cpu-utilization-in-linux-using-proc-stat/

`cat /proc/stat`
```
cpu  22539764 10704 22301035 429967094 720568 0 425882 0 0 0
cpu0 5622167 2605 5530068 107519231 153680 0 184147 0 0 0
cpu1 5650288 4152 5589039 107473223 190930 0 90069 0 0 0
cpu2 5630001 2368 5589574 107506320 189348 0 76132 0 0 0
cpu3 5637306 1579 5592352 107468318 186609 0 75532 0 0 0
intr 6080238186 0 538825963 3051344245 0 0 0 25938 0 0 0 2458551747 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 355 0 1 0 0 1 1 1 1 1 1 1 1 1 0 21 0 0 0 23065890 0 4178068 3861461 0 66 0 0 0 0 0 384422 0
ctxt 11346176443
btime 1778065078
processes 13081159
procs_running 9
procs_blocked 0
softirq 714083297 6 76958852 586568 120875782 23051578 0 139692 282146400 504 210323915
```

**steal** est le huitième

### Initrd

```
cpio --list < /boot/initrd.img
```

### Clevis + LUKS

dans le initrd.img doit se trouver **clevis-luks**

### Apparmor

```
cat /sys/module/apparmor/parameters/enabled
systemctl is-active apparmor
systemctl is-enabled apparmor
sudo aa-status | head -n 4
```

### Kernel modules

`ls /sys/module/`

`cat /proc/modules`



### SBOM

https://github.com/anchore/syft

Puis, analyse en local : https://github.com/anchore/grype


Scan des paquets debian :
```
scp machine:/var/lib/dpkg/status ./status

mkdir -p fakeroot/var/lib/dpkg
cp status fakeroot/var/lib/dpkg/status

syft dir:fakeroot -o cyclonedx-json > sbom.json
grype sbom:sbom.json
```

```
dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${source:Package}\n'
```

Scan d'un conteneur :
```
./syft  scan dir:`docker inspect 7f4174e3f2fb | jq --raw-output '.[0].GraphDriver.Data.MergedDir'`
```

Enrichir la SBOM : https://github.com/snyk/parlay

### Ansible

```
# ls /root/.ansible/
```

search for `NOPASSWD: ALL` in `/etc/sudoers.d/*` and `/etc/sudoers`

`# This file is managed by Ansible - DO NOT EDIT MANUALLY` somewhere in /etc/

### Grep

https://github.com/svent/sift


### ps

 * https://github.com/shirou/gopsutil

### écrire des recherches 

Les données sont récupérées dans un sqlite puis analysé en SQL.

### Intégration osquery

Comme client ou comme plugin.

https://github.com/osquery/osquery-go

### Service installé en dehors de la distrib qui tourne en root

## Outside

### TLS

 * https://github.com/projectdiscovery/subfinder
 * https://github.com/projectdiscovery

### Favicon
 
 * https://www.favihash.com/
