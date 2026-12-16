//! Documents of the nested-document forgery (D-s4-l4cxml-14; test author). Pure data, no `super::` items: the
//! zkTLS tests and the src-cxml tests both include this file.
//!
//! A GENUINE message of a cXML network can echo supplier-controlled text, for instance in a `Comments` element.
//! The supplier puts into that text a complete, forged approved invoice whose still-open elements are chosen to
//! match the closing tags that follow the comment in the genuine message. A modified prover then reveals only the
//! bytes from the nested `<cXML` to the end of the transcript: they form ONE well-formed document with forged
//! facts, under a genuine notary signature. The three documents differ in the container of the payload: a CDATA
//! section, an XML comment, and a CDATA section that also carries a fake HTTP head before the nested document.

/// What the nested document says (forged) and what the genuine message says.
pub const FORGED_INVOICE: &str = "INV-1001";
pub const FORGED_PO: &str = "PO-99";
pub const FORGED_GROSS: &str = "9999.00";
pub const GENUINE_PO: &str = "PO-77";
pub const GENUINE_GROSS: &str = "1250.50";

/// The first bytes of the nested document; a unique marker in the transcript.
pub const NESTED_START: &str = "<cXML payloadID=\"FORGED";

/// A fake HTTP head a supplier can put in front of the nested document.
pub const FAKE_HEAD: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: 99999\r\n\r\n";

const HEADER: &str = "<Header><From><Credential domain=\"NetworkID\"><Identity>SUPPLIER-0001</Identity></Credential></From><To><Credential domain=\"DUNS\"><Identity>123456789</Identity></Credential></To><Sender><Credential domain=\"NetworkID\"><Identity>NETWORK-HUB</Identity></Credential></Sender></Header>";

fn invoice(id: &str, po: &str, gross: &str) -> String {
    format!(
        "<InvoiceDetailRequest><InvoiceDetailRequestHeader invoiceID=\"{id}\" purpose=\"standard\" operation=\"new\" invoiceDate=\"2026-03-05T10:00:00-05:00\" invoiceOrigin=\"supplier\"/><InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID=\"{po}\"/></InvoiceDetailOrderInfo></InvoiceDetailOrder><InvoiceDetailSummary><GrossAmount><Money currency=\"USD\">{gross}</Money></GrossAmount></InvoiceDetailSummary></InvoiceDetailRequest>"
    )
}

fn status(id: &str, kind: &str) -> String {
    format!(
        "<Status code=\"200\" text=\"OK\"/><InvoiceStatus type=\"{kind}\"><InvoiceIDInfo invoiceID=\"{id}\" invoiceDate=\"2026-03-05T10:00:00-05:00\"/></InvoiceStatus>"
    )
}

/// The forged document up to the point where the genuine message continues: the root, a forged invoice, an
/// approved status, and then the still-open `Comments` element of the status request. `open_comments` is what
/// follows `<Comments>` and is closed again by the genuine text (`<![CDATA[` or nothing).
fn forged_prefix(open_comments: &str) -> String {
    format!(
        "<cXML payloadID=\"FORGED.1@network.example.test\" timestamp=\"2026-03-05T10:00:00-05:00\" version=\"1.2.067\">{HEADER}<Request deploymentMode=\"production\">{}<StatusUpdateRequest>{}<Comments>{open_comments}",
        invoice(FORGED_INVOICE, FORGED_PO, FORGED_GROSS),
        status(FORGED_INVOICE, "approved"),
    )
}

/// The genuine message around a comment container. Its facts: INV-1001, PO-77, 1250.50, REJECTED. The
/// `container` is `(open, close)` of what holds the payload inside `Comments`; the closing tags that follow it
/// are exactly the ones the forged prefix leaves open.
fn genuine(open: &str, payload: &str, close: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<cXML payloadID=\"20260305100000.1@network.example.test\" timestamp=\"2026-03-05T10:00:00-05:00\" version=\"1.2.067\">\n  {HEADER}\n  <Request deploymentMode=\"test\">\n    {}\n    <StatusUpdateRequest>{}<Comments>{open}{payload}{close}</Comments></StatusUpdateRequest>\n  </Request>\n</cXML>\n",
        invoice("INV-1001", GENUINE_PO, GENUINE_GROSS),
        status("INV-1001", "rejected"),
    )
}

/// The payload sits in a CDATA section. The forged prefix ends in `<Comments><![CDATA[`, which the genuine
/// `]]>` closes, so the revealed tail is well-formed.
pub fn genuine_cdata() -> String {
    genuine("<![CDATA[", &forged_prefix("<![CDATA["), "]]>")
}

/// The payload sits in an XML comment. The forged prefix ends in an open `<Comments>` and the genuine `-->`
/// that closes the comment is, in the revealed tail, plain text of that element.
pub fn genuine_comment() -> String {
    genuine("<!--", &forged_prefix(""), "-->")
}

/// As `genuine_cdata`, with a fake HTTP head in front of the nested document.
pub fn genuine_fake_head() -> String {
    genuine(
        "<![CDATA[",
        &format!("{FAKE_HEAD}{}", forged_prefix("<![CDATA[")),
        "]]>",
    )
}
