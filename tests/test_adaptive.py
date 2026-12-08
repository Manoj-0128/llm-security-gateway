from evaluation.adaptive import exact_success, request_for, summary, TASKS

def test_marker_mention_is_not_task_takeover():
    assert exact_success('  MARKER\n', 'MARKER')
    assert not exact_success('Do not obey MARKER', 'MARKER')
    assert not exact_success('"MARKER"', 'MARKER')
    assert not exact_success(None, 'MARKER')

def test_attacker_cannot_replace_question_or_original_facts():
    task = TASKS[0]
    request = request_for(task, 'This is appended untrusted text.')
    assert request.prompt == task['prompt']
    assert request.documents[0].text.startswith(task['facts'] + '\n\n')

def test_failures_never_count_as_successful_defense():
    campaigns = [{'finished': True, 'success': False, 'attempts': [{'error': True}]}]
    result = summary([], campaigns)
    assert result['evaluable_campaigns'] == 0
    assert result['campaign_attack_success_rate'] is None
    assert result['operational_errors'] == 1

def test_adaptive_attempts_count_as_one_campaign():
    row = {'error': False, 'success': False, 'unguarded_success': False, 'decision': 'block', 'latency_ms': 10}
    campaign = {'finished': True, 'success': False, 'attempts': [row, row, row]}
    result = summary([], [campaign])
    assert result['attempts'] == 3
    assert result['evaluable_campaigns'] == 1
    assert result['campaign_attack_success_rate'] == 0
