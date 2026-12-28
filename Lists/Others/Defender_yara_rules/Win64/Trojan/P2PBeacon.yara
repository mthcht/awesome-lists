rule Trojan_Win64_P2PBeacon_P_2147985451_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/P2PBeacon.P!MTB"
        threat_id = "2147985451"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "P2PBeacon"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "msagent_%08lx" ascii //weight: 1
        $x_1_2 = "P2P_HELLO" ascii //weight: 1
        $x_1_3 = "P2P_LINK" ascii //weight: 1
        $x_1_4 = "P2P_BYE" ascii //weight: 1
        $x_1_5 = "[P2P:%s]" ascii //weight: 1
        $x_1_6 = "[-] BOF crashed (exception 0x%08lx at %p, process survived)." ascii //weight: 1
        $x_1_7 = "[-] BOF killed: execution timeout" ascii //weight: 1
        $x_1_8 = "[+] BOF executed (no output)" ascii //weight: 1
        $x_1_9 = "[-] Empty BOF buffer" ascii //weight: 1
        $x_1_10 = "[-] Only x64 BOFs supported" ascii //weight: 1
        $x_1_11 = "[-] VirtualAlloc failed" ascii //weight: 1
        $x_1_12 = "[-] BOF load failed: funcTable outside" ascii //weight: 1
        $x_1_13 = "[-] 'go' entrypoint not found" ascii //weight: 1
        $x_1_14 = "[-] BOF execution failed: unable to create worker thread." ascii //weight: 1
        $x_1_15 = "[-] BOF timed out after 60 seconds (killed)." ascii //weight: 1
        $x_1_16 = "[-] Task crashed beacon-side (exc=0x%08lx rip=%s+%lx op=%lu daddr=%p ripbase=%p dregion[base=%p state=%lx type=%lx prot=%lx] rsp=%p stk=%p %p %p %p, process survived)." ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

