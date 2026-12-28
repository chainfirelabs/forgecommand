# Use the Docs page

Read and search the guides that come with this release, and any documents loaded into this controller.

## Docs

The Docs page shows the list of documents, the open document and the sections of that document. At an address with no sign-in you see Documents need sign-in instead.

- To search, type in **Search the documents**. [Search the documents](docs-page.md#search-the-documents) explains what it finds.
- **Refresh** reads the list and the open document again. If that fails, what you were reading stays and the page says it is from earlier.
- If you may load documents you also see **Upload** and **Sync**. [Load your own documents](read-status.md#load-your-own-documents) explains **Sync**.
- A document that was loaded into the controller can have a **Remove** button under its title, for the person recorded as its author or an administrator. A document from the mounted folder needs an administrator in the admin session, and its file must be gone from the folder or the mounted source turned off. The documents that come with the release cannot be removed.
- **Remove** asks you to confirm with **Remove it** or **Keep it**. A removed document is no longer shown and its history is kept. A later sync does not bring it back while its file is unchanged.

## Documents

The **Documents** list names every document, A to Z by title. Select a title to open it. The open one is highlighted. A document loaded into the controller says how it got there: **Uploaded**, **Synced** or **From the mounted folder**.

The page address follows the document and section you choose, so you can bookmark it. With no document in the address, the page opens the first one in the controller's own order, which may not be the first title in the list. In a narrow window the list sits above the document. The [Glossary](glossary.md) explains the words the pages use.

## On this page

**On this page** lists the sections of the open document. Select one to jump to it. The list highlights the section you are reading as you scroll. It is hidden when the window is 1,100 pixels wide or narrower.

## Search the documents

Type in **Search the documents** and the results appear under the box as you type. The page searches in your browser, so it first reads any document it has not opened yet. Until then those documents match by title only, and the page says it is still reading.

The search covers document titles, section headings, and the text of every section. That includes list items, tables and code blocks. Your words are marked in the open document, except inside code blocks and tables.

Every word you type must appear. Leave a word out to widen the search. Short words such as "the", "how" and "my" are ignored, unless nothing else is left. A full stop or comma after a word is ignored too.

Results come in this order:

1. A document or section whose own title holds your words comes first.
2. Next come sections of a document whose title holds them.
3. After those come matches in the text.

Whole words rank above parts of words. If no whole word matches, the search tries again with parts of words, so "templ" finds "template". Among equal matches, a shorter section that is mostly about your words beats a long one that mentions them in passing. At most 12 results are shown, and the heading above them gives the full count.

The search also finds simple plurals and singulars. Typing "template" finds "templates", and "policies" finds "policy".

Press Ctrl+K, or Cmd+K on a Mac, to go to the box. Press / to do the same when you are not typing in a field. Escape closes the results, clears the box and removes the marks from the open document.

Select a result to open that document or section with your words marked.

## Code blocks

Each code block has a **Copy** button in its header row. It copies the code exactly as the block shows it, and nothing more. The button changes to **Copied** for two seconds.

If the browser refuses, the button reads **Select and copy** for four seconds and the code stays selected. Press Ctrl+C, or Cmd+C on a Mac, to copy it yourself.

Some commands are not run by the tests, for example one that needs administrator rights or changes a service. The block then has a note above it: "Our tests don't run this command, because it" followed by the reason, and "Check the result yourself when you run it." Read the reason before you run the command.

## The documents are not available

You see this when the page first loads and cannot get a list of documents, either because the read failed or because the list came back empty. A message also says to check your connection. Select **Refresh** to try again.

## This document is not available

You see this in place of a document when the page has the list but cannot read the one you chose. No sections are listed for it, and you can still open another title under **Documents**. Select **Refresh** to try again.

## Upload a document

**Upload** opens this sheet, which adds one Markdown file to the controller.

1. Under **Markdown file**, choose a `.md` file of up to 512 KB.
2. **Path in the documents folder** takes the file name until you type a path of your own. It must end in `.md`, and it can place the file directly in the folder or one folder below it.
3. Select **Upload** to send the file. There is no further confirmation. **Cancel** closes the sheet without sending.

The controller checks the file with the same rules as a sync. Uploading to the path of a document you added makes a new version of it. Changing another person's document needs an administrator.

If the text of the file breaks a rule, the sheet stays open with the controller's message and up to five findings, with line numbers where it has them, and a count of any others. The file is not shown, and an earlier version of the document stays. Correct the file, choose it again and select **Upload**. A missing file, a wrong path or a file that is too large is also reported in the sheet.

In other cases the sheet closes and a line near the top of the page says what happened, for example that the document was loaded or was already up to date. If the controller did not answer, the line may say that it is not known whether the document was added; select **Refresh** to see. A line about a refused document can end with the link See the sync log.

## Add or remove a document from the command line

On the workstation, `forgecommand docs add notes.md` adds one Markdown file to the Docs page under the same rules as an upload and a sync. `--path team/notes.md` chooses where it appears, and without it the file's own name is the path. `forgecommand docs remove local-notes` removes one document, named as the Docs page shows it. Both run as the local operator, who is an administrator, so they can change other people's documents. Each prints what happened and exits non-zero when it refuses, and `--json` gives the same result as the upload.

The same rules apply as on the page. A shipped document, a mounted document whose file is still in the mounted folder, an unknown name and a document that is already removed are refused. A removal keeps the history and the earlier texts, and a later sync says the document "stays removed" until its file changes or you add it again. One author may hold at most 200 documents.

## Last sync log

This table opens from the link See the sync log, which only people who may load documents get. [Load your own documents](read-status.md#load-your-own-documents) covers the link after a sync. It can also follow a refused upload, and it appears when you open the page if the last recorded run did not load some documents.

The log is for the newest recorded run, whether that was a sync, an upload or a removal. The line above the table says when the run finished and who ran it, and counts the documents loaded, refused, withdrawn and unchanged. The columns are **File**, **Line**, **Rule** and **What happened**. As well as problems, the rows can note the run itself and documents that were loaded or had not changed. **Hide the log** closes it.

If no run has been recorded, the page says so. If the log cannot be read, the page says that your sign-in may not allow it or the controller did not answer.
