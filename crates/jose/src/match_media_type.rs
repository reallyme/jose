// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

/// Compare JOSE `typ` and `cty` media types while applying the optional
/// `application/` shorthand. A subtype containing `/` cannot be shorthand.
pub(crate) fn match_media_type(actual: &str, expected: &str) -> bool {
    let (actual_type, actual_params) = split_parameters(actual);
    let (expected_type, expected_params) = split_parameters(expected);
    let actual_type = strip_application_prefix(actual_type);
    let expected_type = strip_application_prefix(expected_type);
    if actual_type.is_empty()
        || expected_type.is_empty()
        || !actual_type.eq_ignore_ascii_case(expected_type)
    {
        return false;
    }

    match (actual_params, expected_params) {
        (None, None) => true,
        (Some(actual_params), Some(expected_params)) => {
            let mut actual_params = actual_params.split(';');
            let mut expected_params = expected_params.split(';');
            loop {
                match (actual_params.next(), expected_params.next()) {
                    (None, None) => return true,
                    (Some(actual), Some(expected)) if match_parameter(actual, expected) => {}
                    _ => return false,
                }
            }
        }
        _ => false,
    }
}

fn split_parameters(value: &str) -> (&str, Option<&str>) {
    match value.split_once(';') {
        Some((media_type, params)) => (media_type, Some(params)),
        None => (value, None),
    }
}

fn strip_application_prefix(value: &str) -> &str {
    if let Some((prefix, subtype)) = value.split_once('/') {
        if prefix.eq_ignore_ascii_case("application")
            && !subtype.is_empty()
            && !subtype.contains('/')
        {
            return subtype;
        }
    }
    value
}

fn match_parameter(actual: &str, expected: &str) -> bool {
    let actual = actual.trim();
    let expected = expected.trim();
    if actual.is_empty() || expected.is_empty() {
        return false;
    }
    match (actual.split_once('='), expected.split_once('=')) {
        (Some((actual_name, actual_value)), Some((expected_name, expected_value))) => {
            let actual_name = actual_name.trim();
            let expected_name = expected_name.trim();
            !actual_name.is_empty()
                && !expected_name.is_empty()
                && actual_name.eq_ignore_ascii_case(expected_name)
                && actual_value.trim() == expected_value.trim()
        }
        (None, None) => actual.eq_ignore_ascii_case(expected),
        _ => false,
    }
}
