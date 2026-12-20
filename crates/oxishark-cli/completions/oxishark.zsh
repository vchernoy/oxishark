_oxishark() {
    local -a names
    case $words[CURRENT-1] in
        -r|-w|table) _files ;;
        -e) names=(${(f)"$(oxishark --list-output-fields)"}); compadd -a names ;;
        -Y)
            compset -P '*[^a-zA-Z0-9_.]'
            names=(${(f)"$(oxishark --list-fields)"})
            compadd -a names ;;
        -F) compadd pcapng pcap nsecpcap ;;
        -u) compadd s hms ;;
        -t) compadd e r d dd u ud udoy ;;
        --hexdump) compadd frames all ascii delimit noascii time ;;
        -G) compadd fields protocols ftypes dissector-tables decodes ;;
        -T) compadd fields json ek ;;
        -E) compadd header=y header=n quote=d quote=s quote=n occurrence=f occurrence=l occurrence=a bom=y bom=n separator= aggregator= ;;
        -z) compadd conv,ip conv,ipv6 conv,tcp conv,udp endpoints,ip endpoints,ipv6 endpoints,tcp endpoints,udp ;;
        --completions) compadd bash zsh fish ;;
        *) compadd -- -r -w -F -G -d -x -S -t -u --hexdump -Y -T -e -E -c -n -P -q -Q -l -z -o -h -v --help --version --reference --index-offset --completions table ;;
    esac
}
compdef _oxishark oxishark
