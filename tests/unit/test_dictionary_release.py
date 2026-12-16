"""Dictionary changes revoke previously checked browser drafts."""
import pytest

from miniguard.adapters.web_sidebar import consume_web_release, process_web_sidebar_submission
from miniguard.domain.policy import PolicySet
from miniguard.domain.state_machine import ReleaseTicketStore
from miniguard.vault.session_vault import SessionVault


@pytest.mark.parametrize('kind', ['account_add', 'account_remove', 'customer_add', 'customer_remove'])
def test_dictionary_change_burns_old_release(kind):
    accounts = ['old_account']
    customers = ['旧样例公司']
    tickets = ReleaseTicketStore()
    policy = PolicySet()
    payload = {'origin': 'https://chatgpt.com', 'conversation_id': '/test', 'session_id': 'test', 'tab_id': 1, 'text': 'new_account 新样例公司'}
    draft = process_web_sidebar_submission(payload, vault=SessionVault(), ticket_store=tickets, policy=policy, accounts=accounts, customers=customers)
    release = {**payload, 'ticket_id': draft.ticket_id, 'redacted_text': draft.redacted_text}
    if kind == 'account_add':
        accounts.append('new_account')
    elif kind == 'account_remove':
        accounts.clear()
    elif kind == 'customer_add':
        customers.append('新样例公司')
    else:
        customers.clear()
    assert consume_web_release(release, ticket_store=tickets, policy=policy, accounts=accounts, customers=customers)['status'] == 'blocked'
    # Even returning to the original dictionary cannot revive a consumed ticket.
    assert consume_web_release(release, ticket_store=tickets, policy=policy, accounts=['old_account'], customers=['旧样例公司'])['status'] == 'blocked'


def test_dictionary_order_does_not_revoke_release():
    tickets = ReleaseTicketStore()
    policy = PolicySet()
    payload = {'origin': 'https://chatgpt.com', 'session_id': 'test', 'text': 'safe'}
    draft = process_web_sidebar_submission(payload, vault=SessionVault(), ticket_store=tickets, accounts=['a', 'b'])
    assert consume_web_release({**payload, 'ticket_id': draft.ticket_id, 'redacted_text': draft.redacted_text}, ticket_store=tickets, policy=policy, accounts=['b', 'a', 'a'])['status'] == 'authorized'
