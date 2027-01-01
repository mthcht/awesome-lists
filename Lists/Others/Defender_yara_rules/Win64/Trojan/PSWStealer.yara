rule Trojan_Win64_PSWStealer_GNN_2147813279_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.GNN!MTB"
        threat_id = "2147813279"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = {48 8b 05 82 d6 07 00 48 33 c4 48 89 84 24 ?? ?? ?? ?? 45 8b d9 45 0f b6 d0 48 8b 01 48 83 7a 10 00 75 2b 44 0f b6 8c 24 ?? ?? ?? ?? 45 8b c3 41 0f b6 d2 ff 50 60 48 8b 8c 24 ?? ?? ?? ?? 48 33 cc e8 ?? ?? ?? ?? 48 81 c4 ?? ?? ?? ?? c3}  //weight: 10, accuracy: Low
        $x_1_2 = "hhiuew33.com" ascii //weight: 1
        $x_1_3 = "fj4ghga23_fsa.txt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWStealer_PMX_2147974777_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.PMX!MTB"
        threat_id = "2147974777"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "CoCreate 0x%08lx 0x%08lx" ascii //weight: 1
        $x_1_2 = "ph_in.bin" ascii //weight: 1
        $x_1_3 = "Decrypt 0x%08lx err=%lu" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWStealer_ARAF_2147975404_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.ARAF!MTB"
        threat_id = "2147975404"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {8d 50 ff 83 e2 0e 0f b6 14 0a 30 54 06 ff 89 c2 83 e2 0f 0f b6 14 0a 30 14 06 48 83 c0 02 48 3d 01 20 00 00 75 da}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWStealer_ARAC_2147975778_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.ARAC!MTB"
        threat_id = "2147975778"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 89 c1 83 e1 0f 0f b6 8c 0c e0 08 00 00 41 30 0c 06 48 83 c0 01 48 39 c2 75 e5}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWStealer_AMX_2147977163_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.AMX!MTB"
        threat_id = "2147977163"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "webcam" ascii //weight: 1
        $x_1_2 = "Interesting Files" ascii //weight: 1
        $x_1_3 = "SELECT displayName FROM AntiVirusProduct" wide //weight: 1
        $x_1_4 = "%s%s_%04d%02d%02d_%02d%02d%02d.zip" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

rule Trojan_Win64_PSWStealer_BMX_2147977165_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.BMX!MTB"
        threat_id = "2147977165"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_10_1 = "celestium" ascii //weight: 10
        $x_1_2 = "browser extraction crashed" ascii //weight: 1
        $x_1_3 = "Webhook: discord account" ascii //weight: 1
        $x_1_4 = "passwords" ascii //weight: 1
        $x_1_5 = "sending ZIP attachment" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_10_*) and 3 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Win64_PSWStealer_PAHT_2147979311_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.PAHT!MTB"
        threat_id = "2147979311"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {33 d2 8b 04 24 b9 10 00 00 00 f7 f1 8b c2 8b c0 0f b6 44 04 08 8b 0c 24 48 8b 54 24 30 0f b6 0c 0a 33 c8 8b c1 8b 0c 24 48 8b 54 24 30 88 04 0a}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWStealer_ARAX_2147985139_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.ARAX!MTB"
        threat_id = "2147985139"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {30 02 83 c0 01 48 83 c2 01 3c 92 75 f3}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWStealer_ARAX_2147985139_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.ARAX!MTB"
        threat_id = "2147985139"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 8d 4c 24 20 48 03 ca 48 ff c2 41 8a 04 09 34 8b 88 01 49 3b d0 7c e8}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWStealer_NP_2147985435_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.NP!MTB"
        threat_id = "2147985435"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {81 f9 13 17 d2 92 74 ?? 81 f9 b0 29 a3 d7 74 ?? 81 f9 ff 2f 1f f1 74 ?? 81 f9 7f 56 44 f4 74 ?? 81 f9 6a b4 8f 4a}  //weight: 2, accuracy: Low
        $x_2_2 = {89 c2 c1 c2 05 31 d0 ba 6f 18 60 e5 eb ?? 69 c0 4b 35 2e 47 ba 80 79 5b 05 eb ?? f7 d0 ba cf 7f e7 23 31 d1}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Win64_PSWStealer_PAIA_2147985637_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/PSWStealer.PAIA.!MTB"
        threat_id = "2147985637"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_5_1 = {4d 8b c8 48 2b d7 4a 8d 0c 37 49 2b d6 8a 04 0a 30 01 48 ff c1 49 83 e9 01 75}  //weight: 5, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

