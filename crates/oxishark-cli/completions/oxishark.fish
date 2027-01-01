function __oxishark_filter
    set -l text (commandline -ct | string unescape)
    set -l prefix (string replace -r '[a-zA-Z0-9_.]*$' '' -- "$text")
    for name in (oxishark --list-fields --cli)
        echo "$prefix$name"
    end
end
complete -c oxishark -n 'test (count (commandline -opc)) -eq 1' -f -a 'table summary problems analyze'
complete -c oxishark -n 'test (count (commandline -opc)) -eq 2; and contains -- (commandline -opc)[2] summary table problems analyze' -F
complete -c oxishark -s r -r -F
complete -c oxishark -s i -l interface -x -a "(oxishark -D 2>/dev/null | string replace -r '^[0-9]*\. ([^ ]*).*' '\$1')"
complete -c oxishark -s f -x
complete -c oxishark -s s -l snapshot-length -x
complete -c oxishark -s B -l buffer-size -x
complete -c oxishark -s y -l linktype -x
complete -c oxishark -s a -l autostop -x -a 'duration: filesize: files: packets:'
complete -c oxishark -s b -l ring-buffer -x -a 'duration: filesize: files: interval: packets: printname:'
complete -c oxishark -f -s p -l no-promiscuous-mode
complete -c oxishark -f -s I -l monitor-mode
complete -c oxishark -f -s D -l list-interfaces
complete -c oxishark -f -s L -l list-data-link-types
complete -c oxishark -s H -r -F
complete -c oxishark -s o -x -a '(oxishark --complete-pref)'
complete -c oxishark -s N -x -a 'n d nd dn t'
complete -c oxishark -s Y -x -a '(__oxishark_filter)'
complete -c oxishark -s e -x -a '(oxishark --list-output-fields)'
complete -c oxishark -s g
complete -c oxishark -s P
complete -c oxishark -l disable-heuristic -x -a dns_udp
complete -c oxishark -l enable-heuristic -x -a dns_udp
complete -c oxishark -l disable-protocol -x -a 'vxlan ntp ssdp mdns llmnr dhcp'
complete -c oxishark -l enable-protocol -x -a 'vxlan ntp ssdp mdns llmnr dhcp'
complete -c oxishark -l compress -x -a 'gzip lz4 none'
complete -c oxishark -l capture-comment -x
complete -c oxishark -s w -r -F
complete -c oxishark -s W -x -a n
complete -c oxishark -s F -x -a 'pcapng pcap nsecpcap modpcap rh6_1pcap snoop'
complete -c oxishark -l color -f
complete -c oxishark -s x -f
complete -c oxishark -s S -x
complete -c oxishark -l hexdump -x -a 'frames all ascii delimit noascii time'
complete -c oxishark -s G -x -a '(oxishark --complete-reports)'
complete -c oxishark -s T -x -a 'fields json jsonraw ek pdml psml'
complete -c oxishark -s E -x -a 'header=y header=n quote=d quote=s quote=n occurrence=f occurrence=l occurrence=a bom=y bom=n separator= aggregator='
complete -c oxishark -s z -x -a 'conv,eth conv,ip conv,ipv6 conv,tcp conv,udp endpoints,eth endpoints,ip endpoints,ipv6 endpoints,tcp endpoints,udp io,stat,0 io,stat,1 plen,tree ptype,tree ipv6_ptype,tree icmp,srt icmpv6,srt ip_hosts,tree ipv6_hosts,tree ip_srcdst,tree ipv6_srcdst,tree ip_ttl,tree ipv6_hop,tree dests,tree ipv6_dests,tree dns,tree hosts hosts,ipv4 hosts,ipv6 io,phs follow,tcp,raw,0 follow,tcp,ascii,0 follow,tcp,hex,0 follow,tcp,yaml,0 follow,udp,raw,0 follow,udp,ascii,0 follow,udp,hex,0 follow,udp,yaml,0'
complete -c oxishark -l completions -x -a 'bash zsh fish'
complete -c oxishark -x -s j -s J -s O -s X
complete -c oxishark -f -s V -l no-duplicate-keys -l no-optimize -l list-fields -l list-output-fields
complete -c oxishark -x -l elastic-mapping-filter
complete -c oxishark -f -s c -s M -s 2 -s R -s n -s q -s Q -s l -s h -s v -l help -l version -l reference -l flush-lines -l flush-interval -l stats-interval -l stats-file -l index-offset
complete -c oxishark -s u -x -a 's hms'
complete -c oxishark -s t -x -a 'e r d dd a ad adoy u ud udoy'
complete -c oxishark -l log-level -x -a 'error critical warning message info debug noisy'
complete -c oxishark -l log-file -r -F
complete -c oxishark -l log-domains -x -a 'Capture'
complete -c oxishark -l temp-dir -x -a '(__fish_complete_directories)'
complete -c oxishark -l export-objects -x -a 'http,'
complete -c oxishark -l ox-log -x -a 'all conn dns http ssl x509 ssh dhcp ntp ntp_control ntp_private ftp files'
complete -c oxishark -l ox-rules -r -F
complete -c oxishark -l ox-fingerprints
complete -c oxishark -l ox-strict
complete -c oxishark -l ox-log-dir -x -a '(__fish_complete_directories)'
complete -c oxishark -l ox-log-format -x -a 'tsv json'
complete -c oxishark -l ox-log-strict
complete -c oxishark -s d -x -a '(oxishark --complete-decode-as (commandline -ct))'
function __oxishark_glossary
    set -l text (commandline -ct)
    if string match -q 'fields,*' -- "$text"
        oxishark -G "$text" 2>/dev/null | string replace -r '^' 'fields,'
    end
end
complete -c oxishark -s G -x -a '(__oxishark_glossary)'
