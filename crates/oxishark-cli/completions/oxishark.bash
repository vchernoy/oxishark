# Works in bash 3.2 (macOS /bin/bash) and newer: no mapfile, and compopt (bash 4) only where
# its absence is harmless.
_oxishark() {
    local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]} choices prefix name
    COMPREPLY=()
    # Bash normally splits '=' from both neighbours. Readline replaces
    # only the value in that case. Quoted or unsplit words keep the key.
    local key=
    if [[ $cur == = && COMP_CWORD -ge 3 && ${COMP_WORDS[COMP_CWORD-2]} == -E ]]; then
        key=$prev=
        cur=
        prev=-E
    elif [[ $prev == = && COMP_CWORD -ge 4 && ${COMP_WORDS[COMP_CWORD-3]} == -E ]]; then
        key=${COMP_WORDS[COMP_CWORD-2]}=
        prev=-E
    fi
    # Readline may split udp.port==60000:10,d at both == and :.
    # Rebuild the selector but replace only the fragment under the cursor.
    local i=$((COMP_CWORD-1)) left=
    while (( i > 0 )) && [[ ${COMP_WORDS[i]} == [=:]* ]]; do
        (( i >= 2 )) || break
        left=${COMP_WORDS[i-1]}${COMP_WORDS[i]}$left
        i=$((i-2))
    done
    if [[ $cur == : && COMP_CWORD -ge 3 && ${COMP_WORDS[COMP_CWORD-2]} == -o ]]; then
        left=$prev:
        cur=
        i=$((COMP_CWORD-2))
    fi
    if (( i > 0 )) && [[ ${COMP_WORDS[i]} == -o ]]; then
        while IFS= read -r name; do COMPREPLY+=("${name#"$left"}"); done < <(oxishark --complete-pref "$left$cur")
        return 0
    fi
    if (( i > 0 )) && [[ ${COMP_WORDS[i]} == -d ]]; then
        while IFS= read -r name; do
            [[ $name == udp.port== ]] && compopt -o nospace 2>/dev/null
            COMPREPLY+=("${name#"$left"}")
        done < <(oxishark --complete-decode-as "$left$cur")
        return 0
    fi
    if [[ $prev == -G && $cur == fields,* ]]; then
        while IFS=$'\t' read -r name _; do COMPREPLY+=("fields,$name"); done < <(oxishark -G "$cur" 2>/dev/null)
        return 0
    fi
    case $prev in
        -N) choices='n d nd dn t' ;;
        --disable-heuristic|--enable-heuristic) choices='dns_udp' ;;
        --disable-protocol|--enable-protocol) choices='vxlan ntp ssdp mdns llmnr dhcp' ;;
        --compress) choices='gzip lz4 none' ;;
        --log-level) choices='error critical warning message info debug noisy' ;;
        --log-domains) choices='Capture' ;;
        --export-objects) choices='http,' ;;
        --ox-log) choices='all conn dns http ssl x509 ssh dhcp ntp ntp_control ntp_private ftp files' ;;
        --ox-log-format) choices='tsv json' ;;
        --temp-dir|--ox-log-dir)
            compopt -o filenames 2>/dev/null
            while IFS= read -r name; do COMPREPLY+=("$name"); done < <(compgen -d -- "$cur")
            return ;;
        -r|-w|-H|--log-file|--ox-rules|table|summary|problems|analyze)
            compopt -o filenames 2>/dev/null
            while IFS= read -r name; do COMPREPLY+=("$name"); done < <(compgen -f -- "$cur")
            return ;;
        -e)
            while IFS= read -r name; do COMPREPLY+=("$name"); done < <(oxishark --list-output-fields "$cur")
            return ;;
        -Y)
            prefix=${cur%"${cur##*[!a-zA-Z0-9_.]}"}
            while IFS= read -r name; do COMPREPLY+=("$prefix$name"); done < <(oxishark --list-fields --cli "${cur#"$prefix"}")
            return ;;
        -i|--interface)
            # Quoted, and not through `compgen -W`, which would run `$(...)` in a name.
            while IFS= read -r name; do
                printf -v name %q "$name"
                [[ $name == "$cur"* ]] && COMPREPLY+=("$name")
            done < <(oxishark -D 2>/dev/null | sed 's/^[0-9]*\. //; s/ (.*//')
            return 0 ;;
        -a|--autostop)
            compopt -o nospace 2>/dev/null
            choices='duration: filesize: files: packets:' ;;
        -b|--ring-buffer)
            compopt -o nospace 2>/dev/null
            choices='duration: filesize: files: interval: packets: printname:' ;;
        -W) choices='n' ;;
        -F) choices='pcapng pcap nsecpcap modpcap rh6_1pcap snoop' ;;
        -u) choices='s hms' ;;
        -t) choices='e r d dd a ad adoy u ud udoy' ;;
        --hexdump) choices='frames all ascii delimit noascii time' ;;
        -G) choices="$(oxishark --complete-reports)" ;;
        -T) choices='fields json jsonraw ek pdml psml' ;;
        -E) choices='header=y header=n quote=d quote=s quote=n occurrence=f occurrence=l occurrence=a bom=y bom=n separator= aggregator=' ;;
        -z) choices='conv,eth conv,ip conv,ipv6 conv,tcp conv,udp endpoints,eth endpoints,ip endpoints,ipv6 endpoints,tcp endpoints,udp io,stat,0 io,stat,1 plen,tree ptype,tree ipv6_ptype,tree icmp,srt icmpv6,srt ip_hosts,tree ipv6_hosts,tree ip_srcdst,tree ipv6_srcdst,tree ip_ttl,tree ipv6_hop,tree dests,tree ipv6_dests,tree dns,tree hosts hosts,ipv4 hosts,ipv6 io,phs follow,tcp,raw,0 follow,tcp,ascii,0 follow,tcp,hex,0 follow,tcp,yaml,0 follow,udp,raw,0 follow,udp,ascii,0 follow,udp,hex,0 follow,udp,yaml,0' ;;
        --completions) choices='bash zsh fish' ;;
        *) choices='-r -i -f -s -p -I -B -y -a -b -D -L -w -W --compress --capture-comment --disable-protocol --enable-protocol --disable-heuristic --enable-heuristic -F -G -d -x -S -t -u --color --hexdump --temp-dir --export-objects --ox-log --ox-rules --ox-fingerprints --ox-strict --ox-log-dir --ox-log-format --ox-log-strict --log-level --log-domains --log-file -Y -T -e -E -c -M -2 -R -n -N -H -g -P -q -Q -l -z -o -h -v --help --version --reference --flush-lines --flush-interval --stats-interval --stats-file --index-offset --completions -j -J -O -V -X --no-duplicate-keys --no-optimize --list-fields --list-output-fields --elastic-mapping-filter --interface --snapshot-length --buffer-size --linktype --autostop --ring-buffer --no-promiscuous-mode --monitor-mode --list-interfaces --list-data-link-types'
           if (( COMP_CWORD == 1 )); then choices+=' table summary problems analyze'; fi ;;
    esac
    while IFS= read -r name; do
        [[ $name != "$key" ]] && COMPREPLY+=("${name#"$key"}")
    done < <(compgen -W "$choices" -- "$key$cur")
    return 0
}
complete -F _oxishark oxishark
