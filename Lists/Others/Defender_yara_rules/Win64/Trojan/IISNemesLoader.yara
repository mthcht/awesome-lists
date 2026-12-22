rule Trojan_Win64_IISNemesLoader_AM_2147985001_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/IISNemesLoader.AM!MTB"
        threat_id = "2147985001"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "IISNemesLoader"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "11"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {ba 40 06 00 00 4c 8d 0d ?? ?? 06 00 89 c3 48 8d 44 24 30 4c 8d 05 ?? ?? 06 00 48 89 44 24 28 48 8b 05 ?? 3e 08 00 48 89 44 24 20}  //weight: 2, accuracy: Low
        $x_3_2 = {89 54 24 4c 0f c9 41 89 c8 89 ce 41 8b 4a 0c 89 54 24 20 48 89 c2 0f c9 41 89 c9 41 89}  //weight: 3, accuracy: High
        $x_1_3 = "net: callback address taken from chain config" ascii //weight: 1
        $x_1_4 = "net: host clock off" ascii //weight: 1
        $x_1_5 = "net: server refused (status %u)" ascii //weight: 1
        $x_1_6 = "cfg: no static host (chain-only build)" ascii //weight: 1
        $x_1_7 = "svc start %s/%s build=%s pid=%ld" ascii //weight: 1
        $x_1_8 = "svc %s (build %s) loop start" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

