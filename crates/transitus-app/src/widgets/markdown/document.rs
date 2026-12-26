//! The bounded, flat form of a Markdown text.

use pulldown_cmark::{Event, HeadingLevel, Options, Parser, Tag, TagEnd};

use super::CleanText;

/// The most blocks a document may have.
const MAX_BLOCKS: usize = 500;
/// The most accepted links a document may have.
const MAX_LINKS: usize = 20;
/// List items nested deeper than this are drawn at this depth.
const MAX_LIST_DEPTH: usize = 3;

/// A parsed Markdown text: blocks in reading order, without nesting. Tables, strikethrough and
/// footnotes stay literal text, and a quote is an ordinary paragraph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkdownDoc {
    blocks: Vec<Block>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub kind: BlockKind,
    pub spans: Vec<Span>,
    /// The accepted links of the block; their labels are also part of `spans`.
    pub links: Vec<Link>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockKind {
    Heading(u8),
    Paragraph,
    /// A list item at `depth` 1 to 3; `marker` is empty on a further paragraph of an item.
    Item {
        depth: usize,
        marker: String,
    },
    Code,
    Rule,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub style: SpanStyle,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanStyle {
    Text,
    Strong,
    Emphasis,
    Code,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub label: String,
    pub url: String,
}

impl MarkdownDoc {
    /// `source` as a document. A link is kept only when it is https and `allows_link` accepts
    /// it; any other is its label as text. `None` when the source is over `max_bytes`, nothing
    /// visible is left or it has too many blocks or links.
    pub fn parse(
        source: &str,
        max_bytes: usize,
        allows_link: impl Fn(&str) -> bool,
    ) -> Option<Self> {
        if source.len() > max_bytes {
            return None;
        }
        let source = CleanText::clean(source, usize::MAX);
        let mut builder = Builder::default();
        for event in Parser::new_ext(&source, Options::empty()) {
            builder.event(event, &allows_link);
            if builder.blocks.len() > MAX_BLOCKS || builder.links > MAX_LINKS {
                return None;
            }
        }
        builder.flush();
        let blocks = builder.blocks;
        let visible = blocks.iter().any(|block| block.kind != BlockKind::Rule);
        (visible && blocks.len() <= MAX_BLOCKS).then_some(Self { blocks })
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    /// The text shown, one line per block, without the link buttons.
    #[cfg(test)]
    pub fn text(&self) -> String {
        self.blocks
            .iter()
            .map(|block| {
                block
                    .spans
                    .iter()
                    .map(|span| span.text.as_str())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[cfg(test)]
    pub fn links(&self) -> Vec<&Link> {
        self.blocks.iter().flat_map(|block| &block.links).collect()
    }
}

#[derive(Default)]
struct Builder {
    blocks: Vec<Block>,
    current: Option<Block>,
    /// The next number of each open list, `None` for a bulleted one.
    lists: Vec<Option<u64>>,
    /// The marker of an item whose first block has not started.
    marker: Option<String>,
    items: usize,
    strong: usize,
    emphasis: usize,
    code_block: bool,
    html_block: Option<String>,
    /// The open accepted link.
    link: Option<Link>,
    links: usize,
}

impl Builder {
    fn event(&mut self, event: Event<'_>, allows_link: &impl Fn(&str) -> bool) {
        match event {
            Event::Start(tag) => self.start(tag, allows_link),
            Event::End(tag) => self.end(tag),
            Event::Text(text) => {
                let style = if self.code_block {
                    SpanStyle::Code
                } else if self.strong > 0 {
                    SpanStyle::Strong
                } else if self.emphasis > 0 {
                    SpanStyle::Emphasis
                } else {
                    SpanStyle::Text
                };
                self.push(&text, style);
            }
            Event::Code(text) => self.push(&text, SpanStyle::Code),
            Event::Html(html) | Event::InlineHtml(html) => {
                if let Some(block) = &mut self.html_block {
                    block.push_str(&html);
                } else if !Self::only_comments(&html) {
                    self.push(&html, SpanStyle::Text);
                }
            }
            Event::SoftBreak => self.push(" ", SpanStyle::Text),
            Event::HardBreak => self.push("\n", SpanStyle::Text),
            Event::Rule => {
                self.flush();
                self.blocks.push(Block {
                    kind: BlockKind::Rule,
                    spans: Vec::new(),
                    links: Vec::new(),
                });
            }
            // Extensions that are not enabled.
            _ => {}
        }
    }

    fn start(&mut self, tag: Tag<'_>, allows_link: &impl Fn(&str) -> bool) {
        match tag {
            Tag::Paragraph | Tag::BlockQuote(_) => self.flush(),
            Tag::Heading { level, .. } => {
                self.flush();
                self.open(BlockKind::Heading(Self::level(level)));
            }
            Tag::CodeBlock(_) => {
                self.flush();
                self.open(BlockKind::Code);
                self.code_block = true;
            }
            Tag::HtmlBlock => {
                self.flush();
                self.html_block = Some(String::new());
            }
            Tag::List(first) => {
                self.flush();
                self.lists.push(first);
            }
            Tag::Item => {
                self.flush();
                self.items += 1;
                self.marker = Some(match self.lists.last_mut() {
                    Some(Some(number)) => {
                        let marker = format!("{number}.");
                        *number = number.saturating_add(1);
                        marker
                    }
                    _ => "\u{2022}".to_owned(),
                });
            }
            Tag::Emphasis => self.emphasis += 1,
            Tag::Strong => self.strong += 1,
            Tag::Link { dest_url, .. } if Self::is_https(&dest_url) && allows_link(&dest_url) => {
                self.link = Some(Link {
                    label: String::new(),
                    url: dest_url.into_string(),
                });
            }
            // An image is its alt text; the rest are extensions that are not enabled.
            _ => {}
        }
    }

    fn end(&mut self, tag: TagEnd) {
        match tag {
            TagEnd::Paragraph | TagEnd::BlockQuote(_) | TagEnd::Heading(_) => self.flush(),
            TagEnd::CodeBlock => {
                self.code_block = false;
                self.flush();
            }
            TagEnd::HtmlBlock => {
                if let Some(html) = self.html_block.take()
                    && !Self::only_comments(&html)
                {
                    self.push(html.trim_end(), SpanStyle::Text);
                    self.flush();
                }
            }
            TagEnd::List(_) => {
                self.flush();
                self.lists.pop();
            }
            TagEnd::Item => {
                self.flush();
                self.marker = None;
                self.items = self.items.saturating_sub(1);
            }
            TagEnd::Emphasis => self.emphasis = self.emphasis.saturating_sub(1),
            TagEnd::Strong => self.strong = self.strong.saturating_sub(1),
            TagEnd::Link => {
                if let Some(mut link) = self.link.take() {
                    if link.label.trim().is_empty() {
                        link.label.clone_from(&link.url);
                    }
                    self.links += 1;
                    self.block().links.push(link);
                }
            }
            _ => {}
        }
    }

    fn open(&mut self, kind: BlockKind) {
        self.current = Some(Block {
            kind,
            spans: Vec::new(),
            links: Vec::new(),
        });
    }

    /// The block text goes to, opened as a paragraph or a list item when there is none.
    fn block(&mut self) -> &mut Block {
        let items = self.items;
        let marker = &mut self.marker;
        self.current.get_or_insert_with(|| Block {
            kind: if items == 0 {
                BlockKind::Paragraph
            } else {
                BlockKind::Item {
                    depth: items.min(MAX_LIST_DEPTH),
                    marker: marker.take().unwrap_or_default(),
                }
            },
            spans: Vec::new(),
            links: Vec::new(),
        })
    }

    /// Adds `text`, cleaned again: entities decode after the source was cleaned.
    fn push(&mut self, text: &str, style: SpanStyle) {
        let text = CleanText::filter(text, usize::MAX);
        if text.is_empty() {
            return;
        }
        if let Some(link) = &mut self.link {
            link.label.push_str(&text);
        }
        let block = self.block();
        match block.spans.last_mut() {
            Some(last) if last.style == style => last.text.push_str(&text),
            _ => block.spans.push(Span { style, text }),
        }
    }

    /// Ends the current block, dropping one with nothing to see.
    fn flush(&mut self) {
        let Some(mut block) = self.current.take() else {
            return;
        };
        if let Some(last) = block.spans.last_mut() {
            last.text.truncate(last.text.trim_end().len());
        }
        if !block.links.is_empty() || block.spans.iter().any(|span| !span.text.trim().is_empty()) {
            self.blocks.push(block);
        }
    }

    fn level(level: HeadingLevel) -> u8 {
        level as u8
    }

    fn is_https(url: &str) -> bool {
        url.get(.."https://".len())
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
            && url.chars().all(|c| c.is_ascii_graphic())
    }

    /// Whether `html` is nothing but comments, which no Markdown reader sees.
    fn only_comments(html: &str) -> bool {
        let mut rest = html.trim_start();
        while let Some(comment) = rest.strip_prefix("<!--") {
            let Some((_, after)) = comment.split_once("-->") else {
                return false;
            };
            rest = after.trim_start();
        }
        rest.is_empty()
    }
}
