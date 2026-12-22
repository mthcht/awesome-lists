rule Trojan_Win64_PSWDump_MX_2147955786_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWDump.MX!MTB"
        threat_id = "2147955786"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWDump"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 03 48 85 c0 74 09 e8 22 07 01 00 85 c0 75 0b 48 83 c3 08 48 3b df 75 e6 33 c0 48 8b 5c 24 30 48 83 c4 20}  //weight: 1, accuracy: High
        $x_1_2 = "Global\\ChromeDecryptWorkDoneEvent" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWDump_AMX_2147980808_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWDump.AMX!MTB"
        threat_id = "2147980808"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWDump"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "PENUMBRA_KEYFILE" wide //weight: 5
        $x_5_2 = "cc_number" ascii //weight: 5
        $x_5_3 = "encryptedPassword" ascii //weight: 5
        $x_5_4 = "BlockAvSites" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWDump_2147985002_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWDump!atmn"
        threat_id = "2147985002"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWDump"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Penumbra Stealer" ascii //weight: 3
        $x_3_2 = "Run: steal tasks done" ascii //weight: 3
        $x_2_3 = "LoadSettings: webhook decrypt failed (wrong key?)" ascii //weight: 2
        $x_2_4 = "Process: AV-first already done by loader " ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

