use std::fs;

use futileviewer_service::{CellValue, ServiceError, TreeNode};
use plist::{Date, Dictionary, Uid, Value};
use tempfile::tempdir;

use super::*;

fn child<'a>(node: &'a TreeNode, key: &str) -> &'a TreeNode {
    node.children
        .iter()
        .find(|entry| entry.key == key)
        .unwrap_or_else(|| panic!("missing child {key:?} in {:?}", node))
}

fn sample_dictionary(include_uid: bool) -> Dictionary {
    let mut dict = Dictionary::new();
    dict.insert(
        "string".to_string(),
        Value::String("hello 世界".to_string()),
    );
    dict.insert("integer".to_string(), Value::Integer(42.into()));
    dict.insert("negative".to_string(), Value::Integer((-7i64).into()));
    dict.insert("real".to_string(), Value::Real(3.5));
    dict.insert("bool_true".to_string(), Value::Boolean(true));
    dict.insert("bool_false".to_string(), Value::Boolean(false));
    dict.insert(
        "date".to_string(),
        Value::Date(Date::from_xml_format("2024-01-02T03:04:05Z").expect("date")),
    );
    dict.insert(
        "data".to_string(),
        Value::Data(vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
    );
    dict.insert(
        "array".to_string(),
        Value::Array(vec![
            Value::String("first".to_string()),
            Value::Integer(2.into()),
        ]),
    );
    dict.insert(
        "nested".to_string(),
        Value::Dictionary(Dictionary::from_iter([(
            "child",
            Value::String("leaf".to_string()),
        )])),
    );
    if include_uid {
        dict.insert("uid".to_string(), Value::Uid(Uid::new(7)));
    }
    dict
}

fn row_texts(row: &futileviewer_service::RowData) -> Vec<String> {
    row.values
        .iter()
        .map(|value| match value {
            CellValue::Text(text) => text.clone(),
            other => panic!("unexpected cell value: {other:?}"),
        })
        .collect()
}

#[test]
fn parses_xml_plist_with_all_types() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("sample.plist");
    Value::Dictionary(sample_dictionary(false))
        .to_file_xml(&path)
        .expect("write xml plist");

    let header = fs::read(&path).expect("read xml");
    assert!(is_plist_header(&header));

    let root = parse_plist_file(&path).expect("parse xml plist");
    assert_eq!(root.key, "");
    assert_eq!(root.value_type, "Dictionary");

    assert_eq!(child(&root, "string").value_type, "String");
    assert_eq!(child(&root, "string").display_value, "hello 世界");

    let integer = child(&root, "integer");
    assert_eq!(integer.value_type, "Integer");
    assert_eq!(integer.display_value, "42");
    assert_eq!(child(&root, "negative").display_value, "-7");

    let real = child(&root, "real");
    assert_eq!(real.value_type, "Real");
    assert_eq!(real.display_value, "3.5");

    assert_eq!(child(&root, "bool_true").value_type, "Boolean");
    assert_eq!(child(&root, "bool_true").display_value, "true");
    assert_eq!(child(&root, "bool_false").display_value, "false");

    let date = child(&root, "date");
    assert_eq!(date.value_type, "Date");
    assert!(
        date.display_value.starts_with("2024-01-02T03:04:05"),
        "{}",
        date.display_value
    );

    let data = child(&root, "data");
    assert_eq!(data.value_type, "Data");
    assert!(
        data.display_value.contains("6 bytes"),
        "{}",
        data.display_value
    );
    assert!(
        data.display_value.contains("deadbeef"),
        "{}",
        data.display_value
    );

    let array = child(&root, "array");
    assert_eq!(array.value_type, "Array");
    assert_eq!(array.children.len(), 2);
    assert_eq!(array.children[0].key, "0");
    assert_eq!(array.children[0].display_value, "first");
    assert_eq!(array.children[1].key, "1");
    assert_eq!(array.children[1].display_value, "2");

    let nested = child(&root, "nested");
    assert_eq!(nested.value_type, "Dictionary");
    assert_eq!(child(nested, "child").display_value, "leaf");

    let rows = flatten_plist_rows(&root);
    assert!(rows.len() > 10);
    let texts: Vec<Vec<String>> = rows.iter().map(row_texts).collect();
    assert_eq!(texts[0][0], "/");
    assert_eq!(texts[0][1], "Dictionary");
    assert!(texts
        .iter()
        .any(|row| row[0] == "/string" && row[1] == "String" && row[2] == "hello 世界"));
    assert!(texts
        .iter()
        .any(|row| row[0] == "/array/0" && row[1] == "String" && row[2] == "first"));
    assert!(texts
        .iter()
        .any(|row| row[0] == "/nested/child" && row[2] == "leaf"));
}

#[test]
fn parses_binary_bplist_with_all_types() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("sample.bplist");
    Value::Dictionary(sample_dictionary(true))
        .to_file_binary(&path)
        .expect("write binary plist");

    let header = fs::read(&path).expect("read binary");
    assert!(header.starts_with(b"bplist00"));
    assert!(is_plist_header(&header));

    let root = parse_plist_file(&path).expect("parse binary plist");
    assert_eq!(root.value_type, "Dictionary");
    assert_eq!(child(&root, "string").display_value, "hello 世界");
    assert_eq!(child(&root, "integer").display_value, "42");
    assert_eq!(child(&root, "real").value_type, "Real");
    assert_eq!(child(&root, "bool_true").display_value, "true");
    assert_eq!(child(&root, "bool_false").display_value, "false");
    assert_eq!(child(&root, "date").value_type, "Date");
    assert!(child(&root, "data").display_value.contains("6 bytes"));
    assert!(child(&root, "data").display_value.contains("deadbeef"));
    assert_eq!(child(&root, "array").children.len(), 2);
    assert_eq!(child(&root, "nested").value_type, "Dictionary");

    let uid = child(&root, "uid");
    assert_eq!(uid.value_type, "Uid");
    assert_eq!(uid.display_value, "7");

    let rows = flatten_plist_rows(&root);
    assert!(rows.iter().any(|row| {
        let texts = row_texts(row);
        texts[0] == "/uid" && texts[1] == "Uid" && texts[2] == "7"
    }));
}

#[test]
fn header_sniffing_handles_positive_and_negative_cases() {
    let xml_header = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">";
    assert!(is_plist_header(xml_header));
    assert!(is_plist_header(
        b"  \n<plist version=\"1.0\"><dict/></plist>"
    ));
    assert!(is_plist_header(
        b"\xEF\xBB\xBF<?xml version=\"1.0\"?><plist version=\"1.0\">"
    ));
    assert!(is_plist_header(b"bplist00\x00\x01"));

    assert!(!is_plist_header(b"SQLite format 3\0\x10\x00\x01\x01"));
    assert!(!is_plist_header(&[0xff, 0x00, 0x13, 0x37, 0x42, 0x99]));
    assert!(!is_plist_header(b""));
    assert!(!is_plist_header(
        b"<?xml version=\"1.0\"?><root><item/></root>"
    ));
    assert!(!is_plist_header(b"plain text document"));
}

#[test]
fn malformed_plists_return_errors_without_panicking() {
    let temp = tempdir().expect("tempdir");

    let truncated_xml = temp.path().join("truncated.plist");
    fs::write(
        &truncated_xml,
        b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>a</key>",
    )
    .expect("write truncated");
    let xml_error = parse_plist_file(&truncated_xml).expect_err("truncated xml must fail");
    assert!(
        matches!(xml_error, ServiceError::Corrupt(_)),
        "{xml_error:?}"
    );

    let corrupt_binary = temp.path().join("corrupt.bplist");
    fs::write(&corrupt_binary, b"bplist00garbage-not-a-real-archive").expect("write corrupt");
    let binary_error = parse_plist_file(&corrupt_binary).expect_err("corrupt binary must fail");
    assert!(
        matches!(binary_error, ServiceError::Corrupt(_)),
        "{binary_error:?}"
    );

    let random = temp.path().join("random.dat");
    fs::write(&random, [0xff, 0x00, 0xfe, 0x01, 0x02, 0x03]).expect("write random");
    assert!(parse_plist_file(&random).is_err());

    let missing = temp.path().join("missing.plist");
    let missing_error = parse_plist_file(&missing).expect_err("missing file must fail");
    assert!(
        matches!(missing_error, ServiceError::Io(_)),
        "{missing_error:?}"
    );
}

#[test]
fn flatten_rows_include_containers_and_leaves() {
    let root = TreeNode {
        key: String::new(),
        value_type: "Dictionary".to_string(),
        display_value: "1 entries".to_string(),
        raw_value: None,
        children: vec![TreeNode {
            key: "items".to_string(),
            value_type: "Array".to_string(),
            display_value: "[1 items]".to_string(),
            raw_value: None,
            children: vec![TreeNode {
                key: "0".to_string(),
                value_type: "Integer".to_string(),
                display_value: "9".to_string(),
                raw_value: Some("9".to_string()),
                children: Vec::new(),
            }],
        }],
    };
    let rows = flatten_plist_rows(&root);
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].rowid, Some(1));
    assert_eq!(row_texts(&rows[0]), vec!["/", "Dictionary", "1 entries"]);
    assert_eq!(row_texts(&rows[1]), vec!["/items", "Array", "[1 items]"]);
    assert_eq!(row_texts(&rows[2]), vec!["/items/0", "Integer", "9"]);
}

#[test]
fn decodes_nskeyedarchiver_bplist_bytes_with_uid_resolution() {
    let mut root_obj = Dictionary::new();
    root_obj.insert("Size".to_string(), Value::Integer(12345.into()));
    root_obj.insert(
        "LastModified".to_string(),
        Value::Integer(1700000000.into()),
    );
    root_obj.insert("RelativePath".to_string(), Value::Uid(Uid::new(2)));

    let objects = vec![
        Value::String("$null".to_string()),
        Value::Dictionary(root_obj),
        Value::String("Library/SMS/sms.db".to_string()),
    ];

    let mut top = Dictionary::new();
    top.insert("root".to_string(), Value::Uid(Uid::new(1)));

    let mut archive = Dictionary::new();
    archive.insert(
        "$archiver".to_string(),
        Value::String("NSKeyedArchiver".to_string()),
    );
    archive.insert("$objects".to_string(), Value::Array(objects));
    archive.insert("$top".to_string(), Value::Dictionary(top));

    let mut buf = Vec::new();
    Value::Dictionary(archive)
        .to_writer_binary(&mut buf)
        .expect("encode bplist");

    let nodes = decode_bplist_bytes_to_nodes(&buf).expect("decode bplist");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].kind, "nskeyedarchiver");
    let root = &nodes[0].children[0];
    let size_node = root
        .children
        .iter()
        .find(|n| n.label == "Size")
        .expect("Size");
    assert_eq!(size_node.value.as_deref(), Some("12345"));
    let mtime_node = root
        .children
        .iter()
        .find(|n| n.label == "LastModified")
        .expect("LastModified");
    assert_eq!(mtime_node.value.as_deref(), Some("1700000000"));
    let rel_node = root
        .children
        .iter()
        .find(|n| n.label == "RelativePath")
        .expect("RelativePath");
    assert_eq!(rel_node.value.as_deref(), Some("Library/SMS/sms.db"));
}

#[test]
fn a14_decodes_nskeyedarchiver_ns_keys_and_ns_objects_pairing() {
    // Synthetic NSKeyedArchiver MBFile archive where the root object stores
    // its dictionary keys/values as parallel NS.keys / NS.objects UID arrays.
    let mut mb_file_dict = Dictionary::new();
    mb_file_dict.insert(
        "NS.keys".to_string(),
        Value::Array(vec![Value::Uid(Uid::new(2)), Value::Uid(Uid::new(3))]),
    );
    mb_file_dict.insert(
        "NS.objects".to_string(),
        Value::Array(vec![Value::Uid(Uid::new(4)), Value::Uid(Uid::new(5))]),
    );
    mb_file_dict.insert("$class".to_string(), Value::Uid(Uid::new(6)));

    let mut class_dict = Dictionary::new();
    class_dict.insert(
        "$classname".to_string(),
        Value::String("NSMutableDictionary".to_string()),
    );

    let objects = vec![
        Value::String("$null".to_string()),
        Value::Dictionary(mb_file_dict),
        Value::String("Size".to_string()),
        Value::String("LastModified".to_string()),
        Value::Integer(12345.into()),
        Value::Integer(1700000000.into()),
        Value::Dictionary(class_dict),
    ];

    let mut top = Dictionary::new();
    top.insert("MBFile".to_string(), Value::Uid(Uid::new(1)));

    let mut archive = Dictionary::new();
    archive.insert(
        "$archiver".to_string(),
        Value::String("NSKeyedArchiver".to_string()),
    );
    archive.insert("$objects".to_string(), Value::Array(objects));
    archive.insert("$top".to_string(), Value::Dictionary(top));

    let mut buf = Vec::new();
    Value::Dictionary(archive)
        .to_writer_binary(&mut buf)
        .expect("encode bplist");

    let nodes = decode_bplist_bytes_to_nodes(&buf).expect("decode bplist");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].kind, "nskeyedarchiver");
    let mb_file = nodes[0]
        .children
        .iter()
        .find(|n| n.label == "MBFile")
        .expect("MBFile top child");
    let size_node = mb_file
        .children
        .iter()
        .find(|n| n.label == "Size")
        .expect("paired Size child");
    assert_eq!(size_node.value.as_deref(), Some("12345"));
    let mtime_node = mb_file
        .children
        .iter()
        .find(|n| n.label == "LastModified")
        .expect("paired LastModified child");
    assert_eq!(mtime_node.value.as_deref(), Some("1700000000"));
}

#[test]
fn a10_long_decode_string_value_is_capped_with_marker() {
    let long = "X".repeat(5000);
    let nodes = decode_blist_string_helper(&long);
    assert!(nodes.kind == "string");
    let value = nodes.value.expect("value");
    assert!(
        value.ends_with("... (truncated)"),
        "missing marker: {value}"
    );
    let prefix = value.strip_suffix("... (truncated)").expect("suffix");
    assert_eq!(prefix.chars().count(), 4096);

    let short = "ok".to_string();
    let short_node = decode_blist_string_helper(&short);
    assert_eq!(short_node.value.as_deref(), Some("ok"));
}

fn decode_blist_string_helper(text: &str) -> DecodeNode {
    let mut budget = 16usize;
    let mut visiting = Vec::new();
    plist_value_to_decode_node(
        "s",
        &Value::String(text.to_string()),
        None,
        0,
        4,
        &mut budget,
        &mut visiting,
    )
}
