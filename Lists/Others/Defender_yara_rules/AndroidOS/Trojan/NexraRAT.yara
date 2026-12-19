rule Trojan_AndroidOS_NexraRAT_2147984811_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:AndroidOS/NexraRAT!atmn"
        threat_id = "2147984811"
        type = "Trojan"
        platform = "AndroidOS: Android operating system"
        family = "NexraRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_DEXHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "maybeBankWatch" ascii //weight: 1
        $x_1_2 = "lastBankPkg" ascii //weight: 1
        $x_1_3 = "DEFAULT_BANK_MAP" ascii //weight: 1
        $x_1_4 = "BANK_KEYS" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_AndroidOS_NexraRAT_2147984811_1
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:AndroidOS/NexraRAT!atmn"
        threat_id = "2147984811"
        type = "Trojan"
        platform = "AndroidOS: Android operating system"
        family = "NexraRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_DEXHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "maybePlayProtect" ascii //weight: 1
        $x_1_2 = "maybeUnlockRestricted" ascii //weight: 1
        $x_1_3 = "maybeAutoGrant" ascii //weight: 1
        $x_1_4 = "maybeAutoProjection" ascii //weight: 1
        $x_1_5 = "maybeAutoUnlock" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_AndroidOS_NexraRAT_2147984811_2
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:AndroidOS/NexraRAT!atmn"
        threat_id = "2147984811"
        type = "Trojan"
        platform = "AndroidOS: Android operating system"
        family = "NexraRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_DEXHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "maybeBankWatch" ascii //weight: 1
        $x_1_2 = "lastBankPkg" ascii //weight: 1
        $x_1_3 = "Lcom/nexra/rt/InjectActivity" ascii //weight: 1
        $x_1_4 = "Lcom/nexra/rt/KeylogService" ascii //weight: 1
        $x_1_5 = "stealer" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_AndroidOS_NexraRAT_2147984811_3
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:AndroidOS/NexraRAT!atmn"
        threat_id = "2147984811"
        type = "Trojan"
        platform = "AndroidOS: Android operating system"
        family = "NexraRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_DEXHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Lcom/nexra/rt/KeylogService" ascii //weight: 1
        $x_1_2 = "Lcom/nexra/rt/InjectActivity" ascii //weight: 1
        $x_1_3 = "Lcom/nexra/rt/SecretReceiver" ascii //weight: 1
        $x_1_4 = "Lcom/nexra/rt/RealtimeReceiver" ascii //weight: 1
        $x_1_5 = "Lcom/nexra/rt/WatchdogJob" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

