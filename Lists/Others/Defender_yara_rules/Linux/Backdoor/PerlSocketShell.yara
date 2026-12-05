rule Backdoor_Linux_PerlSocketShell_A_2147983604_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Linux/PerlSocketShell.A"
        threat_id = "2147983604"
        type = "Backdoor"
        platform = "Linux: Linux platform"
        family = "PerlSocketShell"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "perl -e " wide //weight: 1
        $x_1_2 = "use Socket;" wide //weight: 1
        $x_1_3 = "socket(" wide //weight: 1
        $x_1_4 = "connect(" wide //weight: 1
        $x_1_5 = "sockaddr_in(" wide //weight: 1
        $x_1_6 = "inet_aton(" wide //weight: 1
        $x_1_7 = "open(STDIN,\">&" wide //weight: 1
        $x_1_8 = "open(STDOUT,\">&" wide //weight: 1
        $x_1_9 = "open(STDERR,\">&" wide //weight: 1
        $x_1_10 = "exec(\"/bin/sh -i\")" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

