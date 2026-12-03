rule Trojan_Win64_KuboShell_A_2147983310_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/KuboShell.A!AMTB"
        threat_id = "2147983310"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "KuboShell"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "19"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySW5mb3JtYXRpb24iOnsiaWQiOiI4MjRmNzM0OC0zZjU3LTRiY2YtYTY3NC1iZGU2ODQ4N2JkMjYi" ascii //weight: 3
        $x_3_2 = "kubo_client.pdb" ascii //weight: 3
        $x_3_3 = "kubo_client_LTS" ascii //weight: 3
        $x_2_4 = "https://uploads.pinata.cloud" ascii //weight: 2
        $x_2_5 = "/ipfs/" ascii //weight: 2
        $x_2_6 = "re.txt" ascii //weight: 2
        $x_1_7 = "C:\\Users\\Public\\" ascii //weight: 1
        $x_1_8 = "runas" ascii //weight: 1
        $x_1_9 = "GetTokenInformation" ascii //weight: 1
        $x_1_10 = "OpenProcessToken" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

