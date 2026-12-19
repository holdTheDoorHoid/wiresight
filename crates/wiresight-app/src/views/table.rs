//! Pieces shared by the sortable tables.

use std::cmp::Ordering;

use eframe::egui::{self, Align, Layout, RichText, Ui};
use egui_extras::{Column, TableBuilder};

use crate::columns::TableColumn;

pub const ROW_HEIGHT: f32 = 30.0;

/// Adds one column per visible table column, sized from its default width.
pub fn columns<'a, C: TableColumn>(mut table: TableBuilder<'a>, visible: &[C]) -> TableBuilder<'a> {
    let last = visible.len().saturating_sub(1);
    for (i, col) in visible.iter().enumerate() {
        let width = col.width();
        let column = if width <= 30.0 {
            Column::exact(width)
        } else if i == last {
            Column::remainder().at_least(width.min(80.0)).clip(true)
        } else {
            Column::initial(width)
                .at_least(width.min(44.0))
                .resizable(true)
                .clip(true)
        };
        table = table.column(column);
    }
    table
}

/// A cell's content, right-aligned for numeric columns.
pub fn cell<C: TableColumn>(ui: &mut Ui, col: C, text: RichText) {
    let label = egui::Label::new(text).selectable(false).truncate();
    if col.numeric() {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(label);
        });
    } else {
        ui.add(label);
    }
}

/// Order with the sort direction applied.
pub fn directed(order: Ordering, descending: bool) -> Ordering {
    if descending { order.reverse() } else { order }
}

/// Case-insensitive text comparison.
pub fn text_cmp(a: &str, b: &str) -> Ordering {
    a.to_lowercase().cmp(&b.to_lowercase())
}

/// Comma-separated values with a header row, quoting where needed.
pub fn csv<C: TableColumn>(visible: &[C], rows: impl Iterator<Item = Vec<String>>) -> String {
    let field = |text: &str| {
        // A leading =, +, - or @ would be read as a formula by spreadsheet
        // programs; a quote mark in front keeps it as text.
        let text = if text.starts_with(['=', '+', '-', '@']) && text.len() > 1 {
            format!("'{text}")
        } else {
            text.to_owned()
        };
        if text.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", text.replace('"', "\"\""))
        } else {
            text
        }
    };
    let mut out = visible
        .iter()
        .map(|c| field(c.label()))
        .collect::<Vec<_>>()
        .join(",");
    out.push_str("\r\n");
    for row in rows {
        out.push_str(&row.iter().map(|t| field(t)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::columns::ProcCol;

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        let text = csv(
            &[ProcCol::Name, ProcCol::Path],
            [vec!["a,b".to_owned(), "=cmd()".to_owned()]].into_iter(),
        );
        assert_eq!(text, "Name,Path\r\n\"a,b\",'=cmd()\r\n");
    }
}
