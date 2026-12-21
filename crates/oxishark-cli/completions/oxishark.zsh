_oxishark() {
    local -a names
    case $words[CURRENT-1] in
        -N) compadd -- n ;;
        --temp-dir) _files -/ ;;
        -r|-w|-H|table|summary) _files ;;
        -e) names=(${(f)"$(oxishark --list-output-fields)"}); compadd -a names ;;
        -Y)
            compset -P '*[^a-zA-Z0-9_.]'
            names=(${(f)"$(oxishark --list-fields)"})
            compadd -a names ;;
        -F) compadd pcapng pcap nsecpcap snoop ;;
        -u) compadd s hms ;;
        -t) compadd e r d dd u ud udoy ;;
        --hexdump) compadd frames all ascii delimit noascii time ;;
        -G) compadd fields protocols ftypes dissector-tables decodes heuristic-decodes defaultprefs currentprefs values ;;
        -T) compadd fields json jsonraw ek ;;
        -E) compadd header=y header=n quote=d quote=s quote=n occurrence=f occurrence=l occurrence=a bom=y bom=n separator= aggregator= ;;
        -z) compadd conv,eth conv,ip conv,ipv6 conv,tcp conv,udp endpoints,eth endpoints,ip endpoints,ipv6 endpoints,tcp endpoints,udp io,stat,0 io,stat,1 plen,tree ptype,tree ip_hosts,tree ;;
        --completions) compadd bash zsh fish ;;
        *) compadd -- -r -w -F -G -d -x -S -t -u --hexdump --temp-dir -Y -T -e -E -c -n -N -H -g -P -q -Q -l -z -o -h -v --help --version --reference --index-offset --completions
           if (( CURRENT == 2 )); then compadd table summary; fi ;;
    esac
}
compdef _oxishark oxishark
