# Answer a decision

Find what is waiting for you, read it, decide, and confirm. A question in a project is answered in a card in its conversation.

## Find what is waiting

User attention required on the Work page lists what the controller says needs a person. Plans waiting for confirmation are left out of it. You confirm or discard a plan on the request's card under Your requests, or on its question card in the project's conversation. Each item says whose attention it needs: yours, an operator's or an administrator's. Some items have no button, and each of those says why.

In the sidebar, a number beside a project under Your projects counts the decisions waiting in it, and the icon of a project that has decisions waiting becomes an exclamation mark. Inside a project, a line under its name says how many decisions are waiting for you, with a link that goes to the newest one.

## Decide

1. Open the item and read what it asks and why.
2. Choose the button that fits. Under User attention required, examples are Approve and Reject with direction for a task's change, Answer as a question, and Approve the whole set or Reject the whole set for work across several repositories. On a request's card under Your requests, examples are Confirm the plan or Discard the plan, Answer planner questions and Answer the agent.
3. For these buttons a sheet opens that shows the facts the decision depends on. Add a reason when it asks for one; it is kept in the audit record.
4. Select the confirm button in the sheet. The controller checks your access and the state of the work again before it acts.

## Answer in the conversation

Inside a project, a question the controller is waiting on appears in the conversation as a card under its message. A plan waiting for confirmation is one of these questions. Apart from a request to share a directory (below), a card you can answer is headed Decision needed and shows Waiting for an answer while the question is open. It lists the answers as choices, each with a short line saying what it does: one marked Recommended and one marked Alternative when the question has them, and Other when it takes an answer in your own words. Nothing is chosen for you, and Send answer stays off until you pick one. Pick one and select Send answer. No sheet opens: your choice and Send answer are the confirmation. The controller applies the answer once, and the agents continue as soon as you answer.

- Other opens a text box for your own words, up to 8,000 characters, and an empty answer is refused. Never write passwords, keys or tokens in it. If you may not answer that way, Other is switched off and gives the reason.
- Once a question is answered, closed another way or expired, its card shows what happened and has no buttons.
- A viewer sees the card but cannot answer it. It has no Decision needed heading and no choices, only Waiting for an answer and the reason. Ask the owner of the project for the collaborator role.
- A request to share a directory has a different card. It says Waiting for the project's owner to answer and names the directory. The owner or an administrator gets Allow read-only access and Do not allow, and each opens a sheet where you confirm. Above the buttons are the choices in [Share a directory](#share-a-directory).
- If you pick an answer and the question changed meanwhile, nothing is sent and the card says so; read it again and choose again.

The number beside a project in the sidebar, and the link under the project name, lead straight to the message of the newest question waiting there.

## Share a directory

The owner's card for a request to share a directory has three choices above its buttons.

- Name. The card fills in the directory's last folder name, and you can change it. Step cards and stop messages show this name in place of the directory's id. It takes up to 60 characters with no control characters, and two live directories of one project can't have the same name.
- Let managed machines use a copy. It's off unless you tick it. Ticked, the card says what it means: ForgeCommand sends a read-only copy of the folder's files to whichever managed machine runs the step, and deletes the copy when the step's agent ends. A machine that crashes, loses power, or is lost or stolen before then can keep the copy, and ForgeCommand can't delete it or prove it's gone. Leave it off for files that must never leave this machine.
- Keep the copy in memory only. It shows only while remote use is ticked. The copy then goes only to a machine that can hold it in memory, so losing power erases it, though that machine can still write the memory to swap. Each machine's card on the Admin page says whether its swap is encrypted. Steps may wait longer for such a machine.

The sheet you confirm shows what you chose at the top, then the directory. None of it can be changed later: to change it, stop sharing the directory and ask for it again. Directories shared before this version have no name, and only work on this machine reads them.

The project's Directories list shows each copy under its directory, with the machine's name, the file count, the size and the state. If a machine never confirms that its copy is gone, the copy is marked not confirmed removed, and the person who allowed the folder, or an administrator, can select Write off and give a reason. Writing a copy off removes nothing from the machine; the reason goes in the audit record with that person's name.

When a machine has reported holding a copy that is not confirmed removed, the line adds that the machine has reported holding it, so it may still be there, and that you can ask an administrator to remove it or write it off. The report may be old, so this does not say the copy is there now. For a copy still marked sent, the line says so when the machine reports that it is removing the copy.

## Decision needed

An open question card that you can answer carries this heading. The card for a request to share a directory is the exception. When a step is held up by the question, the card adds A step waits for this answer.

- While the card loads it says Reading this question…. If the question cannot be read, it says The state of this question could not be read.
- If there is nothing to choose, the card says This question has no answer to choose here. The controller offered none.
- Selecting Other and sending an empty box sends nothing, and the card asks you to write your answer.
- If the controller does not answer after Send answer, your choice stays and the card says what is known. When it is not known whether the answer was recorded, sending the same choice from the same page within 15 minutes, before you reload it or do anything else there, counts as the same answer. After that, look at the question before you send again.

## Waiting for your choice

A project's conversation ends with this card, after the last message, when a request needs you to say how to handle it, for example because the controller could not sort it into a question or work, or does not know which repository the work belongs in. It is shown to people who may make that choice. The card quotes the start of your request and asks whether it is a question or a piece of work. The controller's own reason, with any commands in it, is under Technical details, which is closed until you open it. With several requests waiting, each heading also names its request. The same controls are on the request's card under Your requests.

- To have it planned, pick a project under Project for this work (the label reads No project is registered yet when there is none), or type a name under Or create a new project named (lowercase letters, digits and hyphens). Then select Plan as work. A chosen repository takes precedence over a typed name. With neither, or with a name that breaks the rule, nothing is sent and the page says what to fix.
- To get an answer in words, select Answer as a question.

Either button opens a sheet showing the request and where it stands, and the button of the same name in the sheet confirms. A plan still waits for you to confirm it before anything starts.

## Answer from the message box

You do not have to open a card to answer. When a project has a question that can be answered in words, a strip appears above the message box and says what your message will do: This answers: followed by the question. Write your answer and press Enter, or use the send button, which then reads Answer. The controller records it once, passes it to whatever is waiting (the planner, or the agent), and the question and the number beside the project in the sidebar clear. The conversation shows the question once and your answer once. Answering from the strip and choosing Other on the card do exactly the same thing.

1. Open the project. If a question is waiting, the strip above the message box reads, for example, This answers: The planner needs more information before it can plan this request: - Which file should change?
2. Write your answer in the box (up to 8,000 characters; never passwords, keys or tokens) and press Enter, or use the send button, which reads Answer.
3. To send the same words as a new instruction instead, select Send as a new instruction instead, then send. The question stays open and your message is queued. (While Steer is chosen, the strip says A question is open and the button reads Answer this question: your message steers the work unless you choose to answer.)

- With several questions waiting, the oldest is answered first and the strip says which one, for example This answers (1 of 3). Pick another from the list in the strip.
- A question that needs a choice, such as allowing cloud use or sharing a directory, is never settled by typing. The strip says This question needs a choice on its card, with a button that takes you to the card, and your message is sent as an ordinary instruction.
- If you may not answer a question in words (for example you are a viewer), the strip says why and your message is sent as an instruction.
- If the question changed or was answered by someone else while you were writing, nothing is sent and your words stay in the box. Choose Answer this question or Send as a new instruction instead (Steer instead in Steer mode), then send again. A message is never turned into an instruction without your choice.
- An answer cannot carry files. Remove them, or send the message as a new instruction.
- If an agent stops waiting before your answer reaches it, the conversation says so: The agent stopped waiting before the answer arrived, so the answer was not used. If it still matters, send a direction.

## If the work moved on

If something changed while you were looking, you see This changed while you were looking, the screen refreshes, and nothing is done. Look again before you decide. If the controller does not answer, the page says it does not know whether the action happened; look first (select Refresh). If you select Confirm again from the same page, within 15 minutes and before you reload it, the controller treats it as the same request. After a reload, in another tab or later it may run again, so look before you send it again.

## From any of your devices

A request you made on your phone can be confirmed, canceled or answered from your laptop. Each request card says which device it was asked from, and names the person who asked once that device belongs to a person (for example, Asked by Alex from the phone).
