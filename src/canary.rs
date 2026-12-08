//! Honeypot link injection and robots.txt augmentation.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use lol_html::html_content::ContentType;

/// The invisible link. Humans never see or focus it; crawlers that honour
/// robots.txt never request it (it is `Disallow`ed). Whoever fetches it is a
/// crawler ignoring robots.txt.
pub fn link_html(href: &str) -> String {
    format!(
        "<a href=\"{href}\" rel=\"nofollow\" aria-hidden=\"true\" tabindex=\"-1\" \
         style=\"position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden\">archive</a>"
    )
}

/// Stream an HTML body through lol_html, appending `link` inside `<body>`.
/// Memory stays bounded: output is forwarded chunk by chunk.
pub fn inject(
    mut body: Incoming,
    link: String,
) -> tokio_stream::wrappers::ReceiverStream<Result<Bytes, std::io::Error>> {
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    tokio::spawn(async move {
        let buf: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_buf = buf.clone();
        let mut done_once = false;
        let settings = lol_html::send::Settings::new_send().append_element_content_handler(
            lol_html::element!("body", move |el| {
                if !done_once {
                    el.append(&link, ContentType::Html);
                    done_once = true;
                }
                Ok(())
            }),
        );
        let mut rewriter = Some(lol_html::send::HtmlRewriter::new(
            settings,
            move |c: &[u8]| {
                if let Ok(mut b) = sink_buf.lock() {
                    b.extend_from_slice(c);
                }
            },
        ));
        let take = |buf: &Arc<Mutex<Vec<u8>>>| -> Vec<u8> {
            buf.lock()
                .map(|mut b| std::mem::take(&mut *b))
                .unwrap_or_default()
        };

        while let Some(frame) = body.frame().await {
            let data = match frame {
                Ok(f) => match f.into_data() {
                    Ok(d) => d,
                    Err(_) => continue, // trailers
                },
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e))).await;
                    return;
                }
            };
            let mut out = Vec::new();
            match rewriter.as_mut() {
                Some(rw) => {
                    if rw.write(&data).is_err() {
                        // Give up rewriting; forward what was produced and the raw rest.
                        rewriter = None;
                        out = take(&buf);
                        out.extend_from_slice(&data);
                    } else {
                        out = take(&buf);
                    }
                }
                None => out.extend_from_slice(&data),
            }
            if !out.is_empty() && tx.send(Ok(Bytes::from(out))).await.is_err() {
                return;
            }
        }
        if let Some(rw) = rewriter {
            let _ = rw.end();
        }
        let rest = take(&buf);
        if !rest.is_empty() {
            let _ = tx.send(Ok(Bytes::from(rest))).await;
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// Add `Disallow: <prefix>` to every user-agent group (a crawler only obeys the
/// most specific group that matches it, so a single trailing `*` group is not
/// enough), and add a `*` group if there is none.
pub fn augment_robots(original: &str, prefix: &str) -> String {
    let lines: Vec<&str> = original.lines().collect();
    let mut out = String::with_capacity(original.len() + 128);
    let mut has_star = false;
    for (i, line) in lines.iter().enumerate() {
        out.push_str(line);
        out.push('\n');
        let lower = line.trim().to_ascii_lowercase();
        if let Some(agent) = lower.strip_prefix("user-agent:") {
            if agent.trim() == "*" {
                has_star = true;
            }
            let next_is_agent = lines
                .get(i + 1)
                .map(|n| n.trim().to_ascii_lowercase().starts_with("user-agent:"))
                .unwrap_or(false);
            if !next_is_agent {
                out.push_str(&format!("Disallow: {prefix}\n"));
            }
        }
    }
    if !has_star {
        out.push_str(&format!("\nUser-agent: *\nDisallow: {prefix}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robots_every_group() {
        let r = augment_robots(
            "User-agent: Googlebot\nAllow: /\n\nUser-agent: a\nUser-agent: b\nDisallow: /x\n",
            "/_vx/",
        );
        assert_eq!(r.matches("Disallow: /_vx/").count(), 3, "{r}");
        assert!(r.contains("User-agent: *"));
    }

    #[test]
    fn robots_empty() {
        let r = augment_robots("", "/_vx/");
        assert!(r.contains("User-agent: *\nDisallow: /_vx/"));
    }
}
