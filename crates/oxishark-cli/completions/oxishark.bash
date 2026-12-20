_oxishark() {
    local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]} choices prefix name
    COMPREPLY=()
    case $prev in
        -r|-w|table) compopt -o filenames; mapfile -t COMPREPLY < <(compgen -f -- "$cur"); return ;;
        -e) mapfile -t COMPREPLY < <(oxishark --list-output-fields "$cur"); return ;;
        -Y)
            prefix=${cur%"${cur##*[!a-zA-Z0-9_.]}"}
            while IFS= read -r name; do COMPREPLY+=("$prefix$name"); done < <(oxishark --list-fields "${cur#"$prefix"}")
            return ;;
        -F) choices='pcapng pcap nsecpcap' ;;
        -t) choices='e r d dd' ;;
        --hexdump) choices='frames all ascii delimit noascii time' ;;
        -G) choices='fields protocols ftypes dissector-tables decodes' ;;
        -T) choices='fields json ek' ;;
        -E) choices='header=y header=n quote=d quote=s quote=n occurrence=f occurrence=l occurrence=a bom=y bom=n separator= aggregator=' ;;
        -z) choices='conv,ip conv,ipv6 conv,tcp conv,udp endpoints,ip endpoints,ipv6 endpoints,tcp endpoints,udp' ;;
        --completions) choices='bash zsh fish' ;;
        *) choices='-r -w -F -G -d -x -S -t --hexdump -Y -T -e -E -c -n -P -q -Q -l -z -o -h -v --help --version --reference --index-offset --completions table' ;;
    esac
    mapfile -t COMPREPLY < <(compgen -W "$choices" -- "$cur")
}
complete -F _oxishark oxishark
