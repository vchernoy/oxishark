_oxishark() {
    local -a names
    if [[ $words[CURRENT-1] == -G && $PREFIX == fields,* ]]; then
        names=(${(f)"$(oxishark -G "$PREFIX" 2>/dev/null | cut -f1)"})
        compset -P 'fields,'
        compadd -a names
        return
    fi
    case $words[CURRENT-1] in
        -o) names=(${(f)"$(oxishark --complete-pref "$PREFIX")"}); compadd -a names ;;
        -d)
            names=(${(f)"$(oxishark --complete-decode-as "$PREFIX")"})
            if [[ $names[1] == udp.port== ]]; then compadd -S '' -a names; else compadd -a names; fi ;;
        -N) compadd -- n d nd dn t ;;
        --disable-heuristic|--enable-heuristic) compadd dns_udp ;;
        --disable-protocol|--enable-protocol) compadd vxlan ntp ssdp mdns llmnr dhcp ;;
        --compress) compadd gzip lz4 none ;;
        --log-level) compadd error critical warning message info debug noisy ;;
        --log-domains) compadd Capture ;;
        --export-objects) compadd -S '' http, ;;
        --ox-log) compadd -- all conn dns http ssl x509 ssh dhcp ntp ntp_control ntp_private ftp files ;;
        --ox-log-format) compadd -- tsv json ;;
        --temp-dir|--ox-log-dir) _files -/ ;;
        -r|-w|-H|--log-file|--ox-rules|table|summary|problems|analyze) _files ;;
        -e) names=(${(f)"$(oxishark --list-output-fields)"}); compadd -a names ;;
        -Y)
            compset -P '*[^a-zA-Z0-9_.]'
            names=(${(f)"$(oxishark --list-fields --cli)"})
            compadd -a names ;;
        -i|--interface) names=(${(f)"$(oxishark -D 2>/dev/null | sed 's/^[0-9]*\. //; s/ (.*//')"}); compadd -a names ;;
        -a|--autostop) compadd -S '' duration: filesize: files: packets: ;;
        -b|--ring-buffer) compadd -S '' duration: filesize: files: interval: packets: printname: ;;
        -W) compadd n ;;
        -F) compadd pcapng pcap nsecpcap modpcap rh6_1pcap snoop ;;
        -u) compadd s hms ;;
        -t) compadd e r d dd a ad adoy u ud udoy ;;
        --hexdump) compadd frames all ascii delimit noascii time ;;
        -G) compadd ${(f)"$(oxishark --complete-reports)"} ;;
        -T) compadd fields json jsonraw ek pdml psml ;;
        -E) compadd header=y header=n quote=d quote=s quote=n occurrence=f occurrence=l occurrence=a bom=y bom=n separator= aggregator= ;;
        -z) compadd conv,eth conv,ip conv,ipv6 conv,tcp conv,udp endpoints,eth endpoints,ip endpoints,ipv6 endpoints,tcp endpoints,udp io,stat,0 io,stat,1 plen,tree ptype,tree ipv6_ptype,tree icmp,srt icmpv6,srt ip_hosts,tree ipv6_hosts,tree ip_srcdst,tree ipv6_srcdst,tree ip_ttl,tree ipv6_hop,tree dests,tree ipv6_dests,tree dns,tree hosts hosts,ipv4 hosts,ipv6 io,phs follow,tcp,raw,0 follow,tcp,ascii,0 follow,tcp,hex,0 follow,tcp,yaml,0 follow,udp,raw,0 follow,udp,ascii,0 follow,udp,hex,0 follow,udp,yaml,0 ;;
        --completions) compadd bash zsh fish ;;
        *) compadd -- -r -i -f -s -p -I -B -y -a -b -D -L -w -W --compress --capture-comment --disable-protocol --enable-protocol --disable-heuristic --enable-heuristic -F -G -d -x -S -t -u --color --hexdump --temp-dir --export-objects --ox-log --ox-rules --ox-fingerprints --ox-strict --ox-log-dir --ox-log-format --ox-log-strict --log-level --log-domains --log-file -Y -T -e -E -c -M -2 -R -n -N -H -g -P -q -Q -l -z -o -h -v --help --version --reference --flush-lines --flush-interval --stats-interval --stats-file --index-offset --completions -j -J -O -V -X --no-duplicate-keys --no-optimize --list-fields --list-output-fields --elastic-mapping-filter --interface --snapshot-length --buffer-size --linktype --autostop --ring-buffer --no-promiscuous-mode --monitor-mode --list-interfaces --list-data-link-types
           if (( CURRENT == 2 )); then compadd table summary problems analyze; fi ;;
    esac
}
compdef _oxishark oxishark
