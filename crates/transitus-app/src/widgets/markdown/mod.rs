//! Markdown from outside the program, parsed once ([`MarkdownDoc`]) and drawn with the app's
//! theme and focusable link buttons ([`MarkdownView`]).
//!
//! The source is untrusted: it is bounded in bytes, blocks and links, cleaned of control and
//! text-reordering characters ([`CleanText`]), never loads anything (an image is its alt text),
//! shows raw HTML as the text it is (comments alone are left out) and offers only the https links
//! the caller accepts. The widget opens nothing: a pressed link is a message.

mod clean;
mod document;
mod view;

pub use clean::CleanText;
pub use document::MarkdownDoc;
pub use view::MarkdownView;

#[cfg(test)]
mod tests;
