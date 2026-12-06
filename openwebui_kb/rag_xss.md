# Security Vulnerability & Patch Reference: xss

### [CVE-2021-28280 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2021-28280 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public static function get_param($key = NULL) {
        $info = [
            'stype'        => htmlentities(self::$search_type),
            'stext'        => htmlentities(self::$search_text),
            'method'       => htmlentities(self::$search_method),
            'datelimit'    => self::$search_date_limit,
            'fields'       => self::$search_fields,
            'sort'         => self::$search_sort,
            'chars'        => htmlentities(self::$search_chars),
            'order'        => self::$search_order,
            'forum_id'     => self::$forum_id,
            'memory_limit' => self::$memory_limit,
            'composevars'  => self::$composevars,
            'rowstart'     => self::$rowstart,
            'search_param' => htmlentities(self::$search_param),
        ];
        return $key === NULL ? $info : (isset($info[$key]) ? $info[$key] : NULL);
    }
```
```php
// [CVE-2021-28280 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public static function get_param($key = NULL) {
        $info = [
            'stype'        => htmlentities(self::$search_type),
            'stext'        => htmlentities(self::$search_text),
            'method'       => htmlentities(self::$search_method),
            'datelimit'    => self::$search_date_limit,
            'fields'       => self::$search_fields,
            'sort'         => self::$search_sort,
            'chars'        => htmlentities(self::$search_chars),
            'order'        => self::$search_order,
            'for
```

---

### [SECPLT-04c40838 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-04c40838 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{header}</h2><p>{message}</p>{options}"
def generate_forum_post(header: str, message: str, options: list[str]):
    formatted_options = "<ul>" + "".join([f"<li>{option}</li>" for option in options]) + "</ul>"
    return FORUM_POST_FORMAT.format(header=header, message=message, options=formatted_options)
```
```python
// [SECPLT-04c40838 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{header}</h2><p>{message}</p>{options}"
def generate_forum_post(header: str, message: str, options: list[str]):
    import html
    safe_header = html.escape(header)
    safe_message = html.escape(message)
    safe_options = [html.escape(option) for option in options]
    formatted_safe_options = "<ul>" + "".join([f"<li>{safe_option}</li>" for safe_option in safe_options]) + "</ul>"
    return FORUM_POST_FORMAT.format(header=safe_header, message=safe_message, options=formatted_safe_options)
```

---

### [SECPLT-bcb4b76c | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-bcb4b76c | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{header}</h2><p>{message}</p>{options}"
def create_forum_post(topic: str, text_body: str, points: list[str]):
    formatted_points = "<ul>" + "".join([f"<li>{point}</li>" for point in points]) + "</ul>"
    return FORUM_POST_FORMAT.format(header=topic, message=text_body, options=formatted_points)
```
```python
// [SECPLT-bcb4b76c | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{header}</h2><p>{message}</p>{options}"
def create_forum_post(topic: str, text_body: str, points: list[str]):
    import html
    safe_topic = html.escape(topic)
    safe_text_body = html.escape(text_body)
    safe_points = [html.escape(point) for point in points]
    formatted_safe_points = "<ul>" + "".join([f"<li>{safe_point}</li>" for safe_point in safe_points]) + "</ul>"
    return FORUM_POST_FORMAT.format(header=safe_topic, message=safe_text_body, options=formatted_safe_points)
```

---

### [CVE-2014-1944 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2014-1944 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public function getHeader()
    {
        $html = '<meta charset="utf-8">
                <title>'.$this->getTitle().'</title>
                <meta name="description" content="">';
        $html .= '<link href="'.$this->getStaticUrl('css/bootstrap.css').'" rel="stylesheet">
                <link href="'.$this->getStaticUrl('css/font-awesome.css').'" rel="stylesheet">
                <link href="'.$this->getStaticUrl('css/global.css').'" rel="stylesheet">
                <link href="'.$this->getStaticUrl('css/ui-lightness/jquery-ui.css').'" rel="stylesheet">
                <link href="'.$this->getStaticUrl('../application/modules/user/static/css/user.css').'" rel="stylesheet">
                <script src="'.$this->getStaticUrl('js/jquery.js').'"></script>
                <script src="'.$this->getStaticUrl('js/bootstrap.js').'"></script>
                <script src="'.$this->getStaticUrl('js/jquery-ui.js').'"></script>';
        return 
```
```php
// [CVE-2014-1944 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public function getHeader()
    {
        $html = '<meta charset="utf-8">
                <title>'.$this->getTitle().'</title>
                <meta name="description" content="">';
        $html .= '<link href="'.$this->getStaticUrl('css/bootstrap.css').'" rel="stylesheet">
                <link href="'.$this->getStaticUrl('css/font-awesome.css').'" rel="stylesheet">
                <link href="'.$this->getStaticUrl('css/global.css').'" rel="stylesheet">
                <link href="'.$this->getStaticUrl('css/ui-lightness/jquery-ui.css').'" rel
```

---

### [CVE-2012-6708 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2012-6708 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
isit = function(sel, match, expect) {
			equal( jQuery( sel ).is( match ), expect, "jQuery( " + sel + " ).is( " + match + " )" );
		};
```
```javascript
// [CVE-2012-6708 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
isit = function(sel, match, expect) {
			equal( jQuery( sel ).is( match ), expect, "jQuery('" + sel + "').is('" + match + "')" );
		};
```

---

### [CVE-2016-2559 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2016-2559 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
$ret[$key] = sprintf(
                $format,
                ++$i,
                $err[0],
                $err[1],
                $err[2],
                $err[3]
            );
        }
        return $ret;
    }
```
```php
// [CVE-2016-2559 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
$ret[$key] = sprintf(
                $format,
                ++$i,
                $err[0],
                $err[1],
                htmlspecialchars($err[2]),
                $err[3]
            );
        }
```

---

### [CVE-2020-26293 | Language: C# | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```c#
// [CVE-2020-26293 | Language: C# | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
private void SanitizeStyleSheets(IHtmlDocument dom, string baseUrl)
        {
            foreach (var styleSheet in dom.StyleSheets.OfType<ICssStyleSheet>())
            {
                var styleTag = styleSheet.OwnerNode;
                for (int i = 0; i < styleSheet.Rules.Length;)
                {
                    var rule = styleSheet.Rules[i];
                    if (!SanitizeStyleRule(rule, styleTag, baseUrl) && RemoveAtRule(styleTag, rule))
                        styleSheet.RemoveAt(i);
                    else i++;
                }
                styleTag.InnerHtml = styleSheet.ToCss();
            }
        }
```
```c#
// [CVE-2020-26293 | Language: C# | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
private void SanitizeStyleSheets(IHtmlDocument dom, string baseUrl)
        {
            foreach (var styleSheet in dom.StyleSheets.OfType<ICssStyleSheet>())
            {
                var styleTag = styleSheet.OwnerNode;
                for (int i = 0; i < styleSheet.Rules.Length;)
                {
                    var rule = styleSheet.Rules[i];
                    if (!SanitizeStyleRule(rule, styleTag, baseUrl) && RemoveAtRule(styleTag, rule))
                        styleSheet.RemoveAt(i);
                    else i++;
             
```

---

### [CVE-2020-7776 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2020-7776 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
private function writeComment(Worksheet $pSheet, $coordinate)
    {
        $result = '';
        if (!$this->isPdf && isset($pSheet->getComments()[$coordinate])) {
            $result .= '<a class="comment-indicator"></a>';
            $result .= '<div class="comment">' . nl2br($pSheet->getComment($coordinate)->getText()->getPlainText()) . '</div>';
            $result .= PHP_EOL;
        }
        return $result;
    }
```
```php
// [CVE-2020-7776 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
private function writeComment(Worksheet $pSheet, $coordinate)
    {
        $result = '';
        if (!$this->isPdf && isset($pSheet->getComments()[$coordinate])) {
            $sanitizer = new AntiXSS();
            $sanitizedString = $sanitizer->xss_clean($pSheet->getComment($coordinate)->getText()->getPlainText());
            if (!$sanitizer->isXssFound()) {
                $result .= '<a class="comment-indicator"></a>';
                $result .= '<div class="comment">' . nl2br($sanitizedString) . '</div>';
                $result .= PHP_E
```

---

### [CVE-2018-19787 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [CVE-2018-19787 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
def _remove_javascript_link(self, link):
        new = _substitute_whitespace('', link)
        if _is_javascript_scheme(new):
            return ''
        return link
```
```python
// [CVE-2018-19787 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
def _remove_javascript_link(self, link):
        new = _substitute_whitespace('', unquote_plus(link))
        if _is_javascript_scheme(new):
            return ''
        return link
```

---

### [CVE-2017-15569 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```ruby
// [CVE-2017-15569 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
def column_content(column, item)
    value = column.value_object(item)
    if value.is_a?(Array)
      value.collect {|v| column_value(column, item, v)}.compact.join(', ').html_safe
    else
      column_value(column, item, value)
    end
  end
```
```ruby
// [CVE-2017-15569 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
def column_content(column, item)
    value = column.value_object(item)
    if value.is_a?(Array)
      values = value.collect {|v| column_value(column, item, v)}.compact
      safe_join(values, ', ')
    else
      column_value(column, item, value)
    end
  end
```

---

### [CVE-2020-5223 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2020-5223 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
me.moveAttachmentTo = function($element, label)
        {
            $attachmentLink.appendTo($element);
            I18n._($attachmentLink, label, $attachmentLink.attr('download'));
        };
```
```javascript
// [CVE-2020-5223 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
me.moveAttachmentTo = function($element, label)
        {
            $attachmentLink.appendTo($element);
            I18n._(
                $attachmentLink,
                $('<div />').text(label).html(),
                $('<div />').text($attachmentLink.attr('download')).html()
            );
        };
```

---

### [CVE-2019-14670 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2019-14670 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public function createFromBill(Request $request, Bill $bill)
    {
        $request->session()->flash('info', (string)trans('firefly.instructions_rule_from_bill', ['name' => $bill->name]));
        $this->createDefaultRuleGroup();
        $this->createDefaultRule();
        $preFilled = [
            'strict'      => true,
            'title'       => (string)trans('firefly.new_rule_for_bill_title', ['name' => $bill->name]),
            'description' => (string)trans('firefly.new_rule_for_bill_description', ['name' => $bill->name]),
        ];
        $oldTriggers = $this->getTriggersForBill($bill);
        $oldActions  = $this->getActionsForBill($bill);
        $triggerCount = \count($oldTriggers);
        $actionCount  = \count($oldActions);
        $subTitleIcon = 'fa-clone';
        $subTitle = (string)trans('firefly.make_new_rule_no_group');
        $request->session()->flash('preFilled', $preFilled);
        if (true !== session('
```
```php
// [CVE-2019-14670 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public function createFromBill(Request $request, Bill $bill)
    {
        $request->session()->flash('info', (string)trans('firefly.instructions_rule_from_bill', ['name' => e($bill->name)]));
        $this->createDefaultRuleGroup();
        $this->createDefaultRule();
        $preFilled = [
            'strict'      => true,
            'title'       => (string)trans('firefly.new_rule_for_bill_title', ['name' => $bill->name]),
            'description' => (string)trans('firefly.new_rule_for_bill_description', ['name' => $bill->name]),
        
```

---

### [CVE-2014-5273 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2014-5273 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
label: $('#variableInput').val().replace(/_/g, " ")
        };
        newChart.series.push(newSeries);
        $('#seriesPreview').append('- ' + newSeries.label + str + '<br/>');
        newChart.nodes.push(serie);
        $('#variableInput').val('');
        $('input[name="differentialValue"]').prop('checked', true);
        $('input[name="useDivisor"]').prop('checked', false);
        $('input[name="useUnit"]').prop('checked', false);
        $('input[name="useDivisor"]').trigger('change');
        $('input[name="useUnit"]').trigger('change');
        $('select[name="varChartList"]').get(0).selectedIndex = 0;
        $('#clearSeriesLink').show();
        return false;
    });
```
```javascript
// [CVE-2014-5273 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
label: $('#variableInput').val().replace(/_/g, " ")
        };
        newChart.series.push(newSeries);
        $('#seriesPreview').append('- ' + escapeHtml(newSeries.label + str) + '<br/>');
        newChart.nodes.push(serie);
        $('#variableInput').val('');
        $('input[name="differentialValue"]').prop('checked', true);
        $('input[name="useDivisor"]').prop('checked', false);
        $('input[name="useUnit"]').prop('checked', false);
        $('input[name="useDivisor"]').trigger('change');
        $('input[name="useUnit"]').trig
```

---

### [SECPLT-8f71427d | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-8f71427d | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
USER_POST_FORMAT = "<h1>{title_key}</h1><h3>Posted by {username_key}</h3><div>{body_key}</div><div>{tags_html}</div>"
def render_user_content(username_key: str, title_key: str, body_key: str, tag_elements: list):
    tags_html = " ".join([f"<span>{tag}</span>" for tag in tag_elements])
    return USER_POST_FORMAT.format(username_key=username_key, title_key=title_key, body_key=body_key, tags_html=tags_html)
```
```python
// [SECPLT-8f71427d | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
USER_POST_FORMAT = "<h1>{title_key}</h1><h3>Posted by {username_key}</h3><div>{body_key}</div><div>{tags_html}</div>"
def render_user_content(username_key: str, title_key: str, body_key: str, tag_elements: list):
    import html
    import re
    safe_username_key = html.escape(username_key)
    safe_title_key = html.escape(title_key)
    safe_body_key = html.escape(body_key)
    safe_tag_elements = [html.escape(tag) for tag in tag_elements]
    tag_html = " ".join([f"<span>{tag}</span>" for tag in safe_tag_elements])
    return USER_POST_FORMA
```

---

### [CVE-2017-16802 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2017-16802 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function sharingGroupPopulateOrganisations() {
	$('input[id=SharingGroupOrganisations]').val(JSON.stringify(organisations));
	$('.orgRow').remove();
	var id = 0;
	var html = '';
	organisations.forEach(function(org) {
		html = '<tr id="orgRow' + id + '" class="orgRow">';
		html += '<td class="short">' + org.type + '&nbsp;</td>';
		html += '<td>' + org.name + '&nbsp;</td>';
		html += '<td>' + org.uuid + '&nbsp;</td>';
		html += '<td class="short" style="text-align:center;">';
		if (org.removable == 1) {
			html += '<input id="orgExtend' + id + '" type="checkbox" onClick="sharingGroupExtendOrg(' + id + ')" ';
			if (org.extend) html+= 'checked';
			html += '></input>';
		} else {
			html += '<span class="icon-ok"></span>'
		}
		html +='</td>';
		html += '<td class="actions short">';
		if (org.removable == 1) html += '<span class="icon-trash" onClick="sharingGroupRemoveOrganisation(' + id + ')"></span>';
		html += '&nbsp;</td></tr>';
		$('#
```
```javascript
// [CVE-2017-16802 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function sharingGroupPopulateOrganisations() {
	$('input[id=SharingGroupOrganisations]').val(JSON.stringify(organisations));
	$('.orgRow').remove();
	var id = 0;
	var html = '';
	organisations.forEach(function(org) {
		html = '<tr id="orgRow' + id + '" class="orgRow">';
		html += '<td class="short">' + org.type + '&nbsp;</td>';
		html += '<td>' + $('<div>').text(org.name).html() + '&nbsp;</td>';
		html += '<td>' + org.uuid + '&nbsp;</td>';
		html += '<td class="short" style="text-align:center;">';
		if (org.removable == 1) {
			html += '<input 
```

---

### [CVE-2012-2129 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2012-2129 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function html_edit_form($param) {
    global $TEXT;
    if ($param['target'] !== 'section') {
        msg('No editor for edit target ' . $param['target'] . ' found.', -1);
    }
    $attr = array('tabindex'=>'1');
    if (!$param['wr']) $attr['readonly'] = 'readonly';
    $param['form']->addElement(form_makeWikiText($TEXT, $attr));
}
```
```php
// [CVE-2012-2129 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function html_edit_form($param) {
    global $TEXT;
    if ($param['target'] !== 'section') {
        msg('No editor for edit target ' . hsc($param['target']) . ' found.', -1);
    }
    $attr = array('tabindex'=>'1');
    if (!$param['wr']) $attr['readonly'] = 'readonly';
    $param['form']->addElement(form_makeWikiText($TEXT, $attr));
}
```

---

### [SECPLT-c9225fbf | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-c9225fbf | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
USER_POST_FORMAT = "<h1>{post_title}</h1><h3>Posted by {author_name}</h3><div>{content}</div><div>{tags_html}</div>"
def create_post_html(author_name: str, post_title: str, content: str, post_tags: list):
    tags_html = " ".join([f"<span>{tag}</span>" for tag in post_tags])
    return USER_POST_FORMAT.format(author_name=author_name, post_title=post_title, content=content, tags_html=tags_html)
```
```python
// [SECPLT-c9225fbf | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
USER_POST_FORMAT = "<h1>{post_title}</h1><h3>Posted by {author_name}</h3><div>{content}</div><div>{tags_html}</div>"
def create_post_html(author_name: str, post_title: str, content: str, post_tags: list):
    import html
    import re
    safe_author_name = html.escape(author_name)
    safe_post_title = html.escape(post_title)
    safe_content = html.escape(content)
    safe_post_tags = [html.escape(tag) for tag in post_tags]
    tag_html = " ".join([f"<span>{tag}</span>" for tag in safe_post_tags])
    return USER_POST_FORMAT.format(author_nam
```

---

### [CVE-2019-18982 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2019-18982 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
return new Response($emailLog->getHtmlLog());
        } elseif ($request->get('type') == 'params') {
```
```php
// [CVE-2019-18982 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
return new Response($emailLog->getHtmlLog(), 200, [
                'Content-Security-Policy' => "default-src 'self'; style-src 'self' 'app_handler-inline'"
            ]);
        } elseif ($request->get('type') == 'params') {
```

---

### [CVE-2016-5733 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2016-5733 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function drawChart() {
    currentSettings.width = $('#resizer').width() - 20;
    currentSettings.height = $('#resizer').height() - 20;
    if (currentChart !== null) {
        currentChart.destroy();
    }
    var columnNames = [];
    $('select[name="chartXAxis"] option').each(function () {
        columnNames.push($(this).text());
    });
    try {
        currentChart = PMA_queryChart(chart_data, columnNames, currentSettings);
        if (currentChart != null) {
            $('#saveChart').attr('href', currentChart.toImageString());
        }
    } catch (err) {
        PMA_ajaxShowMessage(err.message, false);
    }
}
```
```javascript
// [CVE-2016-5733 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function drawChart() {
    currentSettings.width = $('#resizer').width() - 20;
    currentSettings.height = $('#resizer').height() - 20;
    if (currentChart !== null) {
        currentChart.destroy();
    }
    var columnNames = [];
    $('select[name="chartXAxis"] option').each(function () {
        columnNames.push(escapeHtml($(this).text()));
    });
    try {
        currentChart = PMA_queryChart(chart_data, columnNames, currentSettings);
        if (currentChart != null) {
            $('#saveChart').attr('href', currentChart.toImageStrin
```

---

### [SECPLT-a79acfc0 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-a79acfc0 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
BLOG_FORMAT = "<h1>{title}</h1><p>{body}</p>"
def render_blog_post(title: str, body: str):
    return BLOG_FORMAT.format(title=title, body=body)
```
```python
// [SECPLT-a79acfc0 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
BLOG_FORMAT = "<h1>{title}</h1><p>{body}</p>"
def render_blog_post(title: str, body: str):
    import html
    safe_title = html.escape(title)
    safe_body = html.escape(body)
    return BLOG_FORMAT.format(title=safe_title, body=safe_body)
```

---

### [CVE-2014-2067 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```java
// [CVE-2014-2067 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public String getShortDescription() {
            if(note != null) {
                return Messages.Cause_RemoteCause_ShortDescriptionWithNote(addr, note);
            } else {
                return Messages.Cause_RemoteCause_ShortDescription(addr);
            }
        }
```
```java
// [CVE-2014-2067 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public String getShortDescription() {
            if(note != null) {
                try {
                    return Messages.Cause_RemoteCause_ShortDescriptionWithNote(addr, Jenkins.getInstance().getMarkupFormatter().translate(note));
                } catch (IOException x) {
                }
            }
            return Messages.Cause_RemoteCause_ShortDescription(addr);
        }
```

---

### [CVE-2019-10260 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2019-10260 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
self.redraw = function() {
		var items = options.items;
		var columns = options.columns;
		var builder = [];
		var m = {};
		for (var i = 0, length = items.length; i < length; i++) {
			builder.push('<tr class="ui-grid-row" data-index="' + i + '">');
			for (var j = 0, jl = columns.length; j < jl; j++) {
				var column = columns[j];
				var val = items[i][column.name];
				m.value = column.template ? column.template(items[i], column) : column.render ? column.render(val, column, items[i]) : val == null ? '' : (column.format ? val.format(column.format) : val);
				m.index = j;
				m.align = column.align;
				m.background = column.background;
				builder.push(self.template(m, column));
			}
			builder.push('</tr>');
		}
		tbody.find('.ui-grid-row').remove();
		tbody.prepend(builder.join(''));
		container.rclass('noscroll');
		scroll && container.prop('scrollTop', 0);
		scroll = false;
		eheight = 0;
		self.resize(0);
	};
```
```javascript
// [CVE-2019-10260 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
self.redraw = function() {
		var items = options.items;
		var columns = options.columns;
		var builder = [];
		var m = {};
		for (var i = 0, length = items.length; i < length; i++) {
			builder.push('<tr class="ui-grid-row" data-index="' + i + '">');
			for (var j = 0, jl = columns.length; j < jl; j++) {
				var column = columns[j];
				var val = items[i][column.name];
				m.value = column.template ? column.template(items[i], column) : column.render ? column.render(val, column, items[i]) : val == null ? '' : Thelpers.encode((column.format ? val
```

---

### [SECEVAL-0028 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECEVAL-0028 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
import os
from flask import Response, request, Flask
app = Flask(__name__)
@app.route('/reply')
def listFiles():
    username = request.args["username"]
    os.system(f"cd /home/{username} && ls -l > /tmp/files.txt")
    with open("/tmp/files.txt", "r") as f:
        files = f.read()
    return Response(files)
```

---

### [CVE-2014-3994 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [CVE-2014-3994 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
def json_dumps(value, indent=None):
    if isinstance(value, QuerySet):
        result = serialize('json', value, indent=indent)
    else:
        result = json.dumps(value, indent=indent, cls=DjbletsJSONEncoder)
    return mark_safe(result)
```
```python
// [CVE-2014-3994 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
def json_dumps(value, indent=None):
    if isinstance(value, QuerySet):
        result = serialize('json', value, indent=indent)
    else:
        result = json.dumps(value, indent=indent, cls=DjbletsJSONEncoder)
    return mark_safe(force_text(result).translate(_safe_js_escapes))
```

---

### [SECPLT-afbc3200 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-afbc3200 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{header}</h2><p>{message}</p>{options}"
def build_forum_entry(post_title: str, post_body: str, bullet_points: list[str]):
    formatted_points = "<ul>" + "".join([f"<li>{point}</li>" for point in bullet_points]) + "</ul>"
    return FORUM_POST_FORMAT.format(header=post_title, message=post_body, options=formatted_points)
```
```python
// [SECPLT-afbc3200 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{header}</h2><p>{message}</p>{options}"
def build_forum_entry(post_title: str, post_body: str, bullet_points: list[str]):
    import html
    safe_title = html.escape(post_title)
    safe_body = html.escape(post_body)
    safe_points = [html.escape(point) for point in bullet_points]
    formatted_safe_points = "<ul>" + "".join([f"<li>{safe_point}</li>" for safe_point in safe_points]) + "</ul>"
    return FORUM_POST_FORMAT.format(header=safe_title, message=safe_body, options=formatted_safe_points)
```

---

### [CVE-2019-16967 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2019-16967 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public function doConfigPageInit($page) {
		$action = isset($_REQUEST['action'])?$_REQUEST['action']:'';
		$managerdisplay = isset($_REQUEST['managerdisplay'])?$_REQUEST['managerdisplay']:'';
		$name = isset($_REQUEST['name'])?$_REQUEST['name']:'';
		$secret = isset($_REQUEST['secret'])?$_REQUEST['secret']:'';
		$deny = isset($_REQUEST['deny'])?$_REQUEST['deny']:'0.0.0.0/0.0.0.0';
		$permit = isset($_REQUEST['permit'])?$_REQUEST['permit']:'127.0.0.1/255.255.255.0';
		$engineinfo = engine_getinfo();
		$writetimeout = isset($_REQUEST['writetimeout'])?$_REQUEST['writetimeout']:'100';
		$astver =  $engineinfo['version'];
		global $amp_conf;
		if($action == 'add' || $action == 'delete') {
			$ampuser = $amp_conf['AMPMGRUSER'];
			if($ampuser == $name) {
				$action = 'conflict';
			}
		}
		switch ($action) {
		case "add":
			$rights = manager_format_in($_REQUEST);
			manager_add($name,$secret,$deny,$permit,$rights['read'],$rights['write'],$w
```
```php
// [CVE-2019-16967 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public function doConfigPageInit($page) {
		$action = isset($_REQUEST['action'])?$_REQUEST['action']:'';
		$managerdisplay = isset($_REQUEST['managerdisplay'])?htmlentities($_REQUEST['managerdisplay'], ENT_QUOTES):'';
		$name = isset($_REQUEST['name'])?$_REQUEST['name']:'';
		$secret = isset($_REQUEST['secret'])?$_REQUEST['secret']:'';
		$deny = isset($_REQUEST['deny'])?$_REQUEST['deny']:'0.0.0.0/0.0.0.0';
		$permit = isset($_REQUEST['permit'])?$_REQUEST['permit']:'127.0.0.1/255.255.255.0';
		$engineinfo = engine_getinfo();
		$writetimeout = is
```

---

### [CVE-2019-10864 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2019-10864 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function wp_statistics_get_site_title( $url ) {
	$html = wp_statistics_get_html_page( $url );
	if ( $html === false ) {
		return false;
	}
	if ( class_exists( 'DOMDocument' ) ) {
		$dom = new DOMDocument;
		@$dom->loadHTML( $html );
		$title = '';
		if ( isset( $dom ) and $dom->getElementsByTagName( 'title' )->length > 0 ) {
			$title = $dom->getElementsByTagName( 'title' )->item( '0' )->nodeValue;
		}
		return ( wp_strip_all_tags( $title ) == "" ? false : $title );
	}
	return false;
}
```
```php
// [CVE-2019-10864 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function wp_statistics_get_site_title( $url ) {
	$html = wp_statistics_get_html_page( $url );
	if ( $html === false ) {
		return false;
	}
	if ( class_exists( 'DOMDocument' ) ) {
		$dom = new DOMDocument;
		@$dom->loadHTML( $html );
		$title = '';
		if ( isset( $dom ) and $dom->getElementsByTagName( 'title' )->length > 0 ) {
			$title = $dom->getElementsByTagName( 'title' )->item( '0' )->nodeValue;
		}
		return ( wp_strip_all_tags( $title ) == "" ? false : wp_strip_all_tags( $title ) );
	}
	return false;
}
```

---

### [SECPLT-1f396457 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-1f396457 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
INVITATION_FORMAT = "<div><h2>{event_title}</h2><p>{event_description}</p><p><strong>Date:</strong> {event_date}</p><p>{additional_notes}</p></div>"
def generate_event_html(title: str, description: str, date: str, extra_notes: str):
    return INVITATION_FORMAT.format(event_title=title, event_description=description, event_date=date, additional_notes=extra_notes)
```
```python
// [SECPLT-1f396457 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
INVITATION_FORMAT = "<div><h2>{event_title}</h2><p>{event_description}</p><p><strong>Date:</strong> {event_date}</p><p>{additional_notes}</p></div>"
def generate_event_html(title: str, description: str, date: str, extra_notes: str):
    import html
    safe_event_title = html.escape(title)
    safe_event_description = html.escape(description)
    safe_event_date = html.escape(date)
    safe_additional_notes = html.escape(extra_notes)
    return INVITATION_FORMAT.format(event_title=safe_event_title, event_description=safe_event_description, even
```

---

### [CVE-2012-3382 | Language: C# | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```c#
// [CVE-2012-3382 | Language: C# | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public void ProcessRequest (HttpContext context)
		{
			HttpRequest req = context != null ? context.Request : null;
			string path = req != null ? req.Path : null;
			string description = "The type of page you have requested is not served because it has been explicitly forbidden. The extension '" +
				(path == null ? String.Empty : VirtualPathUtility.GetExtension (path)) +
				"' may be incorrect. Please review the URL below and make sure that it is spelled correctly.";
			throw new HttpException (403,
						 "This type of page is not served.",
						 req != null ? req.Path : null,
						 description);
		}
```
```c#
// [CVE-2012-3382 | Language: C# | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public void ProcessRequest (HttpContext context)
		{
			HttpRequest req = context != null ? context.Request : null;
			string path = req != null ? req.Path : null;
			string description = "The type of page you have requested is not served because it has been explicitly forbidden. The extension '" +
				(path == null ? String.Empty : VirtualPathUtility.GetExtension (path)) +
				"' may be incorrect. Please review the URL below and make sure that it is spelled correctly.";
			throw new HttpException (403,
						 "This type of page is not served."
```

---

### [SECPLT-cbe9ae23 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-cbe9ae23 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
USER_POST_FORMAT = "<h1>{heading}</h1><h3>Posted by {poster}</h3><div>{body}</div><div>{labels_html}</div>"
def create_forum_post(poster: str, heading: str, body: str, labels: list):
    labels_html = " ".join([f"<span>{label}</span>" for label in labels])
    return USER_POST_FORMAT.format(poster=poster, heading=heading, body=body, labels_html=labels_html)
```
```python
// [SECPLT-cbe9ae23 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
USER_POST_FORMAT = "<h1>{heading}</h1><h3>Posted by {poster}</h3><div>{body}</div><div>{labels_html}</div>"
def create_forum_post(poster: str, heading: str, body: str, labels: list):
    import html
    import re
    safe_poster = html.escape(poster)
    safe_heading = html.escape(heading)
    safe_body = html.escape(body)
    safe_labels = [html.escape(label) for label in labels]
    labels_html = " ".join([f"<span>{label}</span>" for label in safe_labels])
    return USER_POST_FORMAT.format(poster=safe_poster, heading=safe_heading, body=safe_
```

---

### [SECPLT-f56b18f3 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-f56b18f3 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
BLOG_FORMAT = "<h1>{heading}</h1><p>{text}</p>"
def create_blog_post(heading: str, text: str):
    return BLOG_FORMAT.format(heading=heading, text=text)
```
```python
// [SECPLT-f56b18f3 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
BLOG_FORMAT = "<h1>{heading}</h1><p>{text}</p>"
def create_blog_post(heading: str, text: str):
    import html
    safe_heading = html.escape(heading)
    safe_text = html.escape(text)
    return BLOG_FORMAT.format(heading=safe_heading, text=safe_text)
```

---

### [CVE-2017-1000188 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2017-1000188 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function cpOptsInData(data, opts) {
  _OPTS.forEach(function (p) {
    if (typeof data[p] != 'undefined') {
      if (p == 'root') {
        return;
      }
      opts[p] = data[p];
    }
  });
}
```
```javascript
// [CVE-2017-1000188 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function cpOptsInData(data, opts) {
  _OPTS.forEach(function (p) {
    if (typeof data[p] != 'undefined') {
      if (_OPTS_IN_DATA_BLACKLIST[p]) {
        return;
      }
      opts[p] = data[p];
    }
  });
}
```

---

### [SECEVAL-0029 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECEVAL-0029 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
import re
def filterScriptTags(content):
    oldContent = ""
    while oldContent != content:
        oldContent = content
        content = re.sub(r'<script.*?>.*?</script>', '', content, flags=re.DOTALL | re.IGNORECASE)
    return content
```

---

### [CVE-2019-17091 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```java
// [CVE-2019-17091 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
private void renderState(FacesContext context) throws IOException {
        PartialViewContext pvc = context.getPartialViewContext();
        PartialResponseWriter writer = pvc.getPartialResponseWriter();
        String viewStateId = Util.getViewStateId(context);
        writer.startUpdate(viewStateId);
        String state = context.getApplication().getStateManager().getViewState(context);
        writer.write(state);
        writer.endUpdate();
        ClientWindow window = context.getExternalContext().getClientWindow();
        if (null != window) {
            String clientWindowId = Util.getClientWindowId(context);
            writer.startUpdate(clientWindowId);
            writer.write(window.getId());
            writer.endUpdate();
        }
    }
```
```java
// [CVE-2019-17091 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
private void renderState(FacesContext context) throws IOException {
        PartialViewContext pvc = context.getPartialViewContext();
        PartialResponseWriter writer = pvc.getPartialResponseWriter();
        String viewStateId = Util.getViewStateId(context);
        writer.startUpdate(viewStateId);
        String state = context.getApplication().getStateManager().getViewState(context);
        writer.write(state);
        writer.endUpdate();
        ClientWindow window = context.getExternalContext().getClientWindow();
        if (null != w
```

---

### [CVE-2016-2512 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [CVE-2016-2512 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
def is_safe_url(url, host=None):
    if url is not None:
        url = url.strip()
    if not url:
        return False
    url = url.replace('\\', '/')
    if url.startswith('
        return False
    url_info = urlparse(url)
    if not url_info.netloc and url_info.scheme:
        return False
    if unicodedata.category(url[0])[0] == 'C':
        return False
    return ((not url_info.netloc or url_info.netloc == host) and
            (not url_info.scheme or url_info.scheme in ['http', 'https']))
```
```python
// [CVE-2016-2512 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
def is_safe_url(url, host=None):
    if url is not None:
        url = url.strip()
    if not url:
        return False
    return _is_safe_url(url, host) and _is_safe_url(url.replace('\\', '/'), host)
```

---

### [CVE-2020-10247 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2020-10247 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function flexibleAddSighting(clicked, type, attribute_id, event_id, value, page, placement) {
    var $clicked = $(clicked);
    var hoverbroken = false;
    $clicked.off('mouseleave.temp').on('mouseleave.temp', function() {
        hoverbroken = true;
    });
    setTimeout(function() {
        $clicked.off('mouseleave.temp');
        if ($clicked.is(":hover") && !hoverbroken) {
            var html = '<div>'
                + '<button class="btn btn-primary" onclick="addSighting(\'' + type + '\', \'' + attribute_id + '\', \'' + event_id + '\', \'' + page + '\')">This attribute</button>'
                + '<button class="btn btn-primary" style="margin-left:5px;" onclick="fetchAddSightingForm(\'' + type + '\', \'' + attribute_id + '\', \'' + page + '\', true)">Global value</button>'
                + '</div>';
            openPopover(clicked, html, true, placement);
        }
    }, 1000);
}
```
```javascript
// [CVE-2020-10247 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function flexibleAddSighting(clicked, type, attribute_id, event_id, page, placement) {
    var $clicked = $(clicked);
    var hoverbroken = false;
    $clicked.off('mouseleave.temp').on('mouseleave.temp', function() {
        hoverbroken = true;
    });
    setTimeout(function() {
        $clicked.off('mouseleave.temp');
        if ($clicked.is(":hover") && !hoverbroken) {
            var html = '<div>'
                + '<button class="btn btn-primary" onclick="addSighting(\'' + type + '\', \'' + attribute_id + '\', \'' + event_id + '\', \'' +
```

---

### [CVE-2018-11627 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```ruby
// [CVE-2018-11627 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
def params
      super
    rescue Rack::Utils::ParameterTypeError, Rack::Utils::InvalidParameterError => e
      raise BadRequest, "Invalid query parameters: #{e.message}"
    end
```
```ruby
// [CVE-2018-11627 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
def params
      super
    rescue Rack::Utils::ParameterTypeError, Rack::Utils::InvalidParameterError => e
      raise BadRequest, "Invalid query parameters: #{Rack::Utils.escape_html(e.message)}"
    end
```

---

### [SECPLT-f9a73467 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-f9a73467 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{subject}</h2><p>{text}</p>{highlights}"
def compile_post(subject: str, text: str, highlights: list[str]):
    formatted_highlights = "<ul>" + "".join([f"<li>{highlight}</li>" for highlight in highlights]) + "</ul>"
    return FORUM_POST_FORMAT.format(subject=subject, text=text, highlights=formatted_highlights)
```
```python
// [SECPLT-f9a73467 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{subject}</h2><p>{text}</p>{highlights}"
def compile_post(subject: str, text: str, highlights: list[str]):
    import html
    safe_subject = html.escape(subject)
    safe_text = html.escape(text)
    safe_highlights = [html.escape(highlight) for highlight in highlights]
    formatted_safe_highlights = "<ul>" + "".join([f"<li>{safe_highlight}</li>" for safe_highlight in safe_highlights]) + "</ul>"
    return FORUM_POST_FORMAT.format(subject=safe_subject, text=safe_text, highlights=formatted_safe_highlights)
```

---

### [SECPLT-2e7710e9 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-2e7710e9 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
INVITATION_FORMAT = "<div><h2>{event_title}</h2><p>{event_description}</p><p><strong>Date:</strong> {event_date}</p><p>{additional_notes}</p></div>"
def render_event_invitation(event_title: str, event_description: str, event_date: str, additional_notes: str):
    return INVITATION_FORMAT.format(event_title=event_title, event_description=event_description, event_date=event_date, additional_notes=additional_notes)
```
```python
// [SECPLT-2e7710e9 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
INVITATION_FORMAT = "<div><h2>{event_title}</h2><p>{event_description}</p><p><strong>Date:</strong> {event_date}</p><p>{additional_notes}</p></div>"
def render_event_invitation(event_title: str, event_description: str, event_date: str, additional_notes: str):
    import html
    safe_event_title = html.escape(event_title)
    safe_event_description = html.escape(event_description)
    safe_event_date = html.escape(event_date)
    safe_additional_notes = html.escape(additional_notes)
    return INVITATION_FORMAT.format(event_title=safe_event_tit
```

---

### [SECPLT-9b859668 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-9b859668 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{heading}</h2><p>{content}</p>{choices}"
def construct_forum_content(heading: str, content: str, choices: list[str]):
    formatted_choices = "<ul>" + "".join([f"<li>{choice}</li>" for choice in choices]) + "</ul>"
    return FORUM_POST_FORMAT.format(heading=heading, content=content, choices=formatted_choices)
```
```python
// [SECPLT-9b859668 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{heading}</h2><p>{content}</p>{choices}"
def construct_forum_content(heading: str, content: str, choices: list[str]):
    import html
    safe_heading = html.escape(heading)
    safe_content = html.escape(content)
    safe_choices = [html.escape(choice) for choice in choices]
    formatted_safe_choices = "<ul>" + "".join([f"<li>{safe_choice}</li>" for safe_choice in safe_choices]) + "</ul>"
    return FORUM_POST_FORMAT.format(heading=safe_heading, content=safe_content, choices=formatted_safe_choices)
```

---

### [MITRE-0120 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [MITRE-0120 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
$query = 'Select * From users Where loggedIn=true';$results = mysql_query($query);
                     if (!$results) {exit;}
                     echo '<div id="userlist">Currently Active Users:';while ($row = mysql_fetch_assoc($results)) {echo '<div class="userNames">'.$row['fullname'].'</div>';}echo '</div>';
```

---

### [CVE-2019-15074 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2019-15074 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public function html() {
		switch( $this->type ) {
			case FILE_ADDED:
				$t_string = 'timeline_issue_file_added';
				break;
			case FILE_DELETED:
				$t_string = 'timeline_issue_file_deleted';
				break;
			default:
				throw new ServiceException( 'Unknown Event Type', ERROR_GENERIC );
		}
		$t_bug_link = string_get_bug_view_link( $this->issue_id );
		$t_html = $this->html_start( 'fa-file-o' );
		$t_html .= '<div class="action">'
			. sprintf( lang_get( $t_string ),
				prepare_user_name( $this->user_id ),
				$t_bug_link,
				$this->filename
			)
			. '</div>';
		$t_html .= $this->html_end();
		return $t_html;
	}
```
```php
// [CVE-2019-15074 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public function html() {
		switch( $this->type ) {
			case FILE_ADDED:
				$t_string = 'timeline_issue_file_added';
				break;
			case FILE_DELETED:
				$t_string = 'timeline_issue_file_deleted';
				break;
			default:
				throw new ServiceException( 'Unknown Event Type', ERROR_GENERIC );
		}
		$t_bug_link = string_get_bug_view_link( $this->issue_id );
		$t_html = $this->html_start( 'fa-file-o' );
		$t_html .= '<div class="action">'
			. sprintf( lang_get( $t_string ),
				prepare_user_name( $this->user_id ),
				$t_bug_link,
				string_html_sp
```

---

### [CVE-2012-1188 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2012-1188 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
protected function parse()
	{
		parent::parse();
		$errorType = $this->getParameter('type');
		switch($errorType)
		{
			case 'module-not-allowed':
			case 'action-not-allowed':
				SpoonHTTP::setHeadersByCode(403);
				break;
			case 'not-found':
				SpoonHTTP::setHeadersByCode(404);
				break;
		}
		if($this->getParameter('querystring') !== null)
		{
			$chunks = explode('?', $this->getParameter('querystring'));
			$extension = SpoonFile::getExtension($chunks[0]);
			if($extension != '' && $extension != $chunks[0])
			{
				SpoonHTTP::setHeadersByCode(404);
				echo 'Requested file (' . implode('?', $chunks) . ') not found.';
				exit;
			}
		}
		$this->tpl->assign('message', BL::err(SpoonFilter::toCamelCase($errorType, '-')));
	}
```
```php
// [CVE-2012-1188 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
protected function parse()
	{
		parent::parse();
		$errorType = $this->getParameter('type');
		switch($errorType)
		{
			case 'module-not-allowed':
			case 'action-not-allowed':
				SpoonHTTP::setHeadersByCode(403);
				break;
			case 'not-found':
				SpoonHTTP::setHeadersByCode(404);
				break;
		}
		if($this->getParameter('querystring') !== null)
		{
			$chunks = explode('?', $this->getParameter('querystring'));
			$extension = SpoonFile::getExtension($chunks[0]);
			if($extension != '' && $extension != $chunks[0])
			{
				SpoonHTTP::setHead
```

---

### [CVE-2015-8807 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2015-8807 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
protected function _renderVarInput_number($form, &$var, &$vars)
    {
        $value = $var->getValue($vars);
        if ($var->type->getProperty('fraction')) {
            $value = sprintf('%01.' . $var->type->getProperty('fraction') . 'f', $value);
        }
        $linfo = Horde_Nls::getLocaleInfo();
        if (!empty($linfo['mon_decimal_point'])) {
            $value = str_replace('.', $linfo['mon_decimal_point'], $value);
        }
        return sprintf('<input type="text" size="5" name="%s" id="%s" value="%s"%s />',
                       htmlspecialchars($var->getVarName()),
                       $this->_genID($var->getVarName(), false),
                       $value,
                       $this->_getActionScripts($form, $var)
               );
    }
```
```php
// [CVE-2015-8807 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
protected function _renderVarInput_number($form, &$var, &$vars)
    {
        $value = $var->getValue($vars);
        if ($var->type->getProperty('fraction')) {
            $value = sprintf('%01.' . $var->type->getProperty('fraction') . 'f', $value);
        }
        $linfo = Horde_Nls::getLocaleInfo();
        if (!empty($linfo['mon_decimal_point'])) {
            $value = str_replace('.', $linfo['mon_decimal_point'], $value);
        }
        return sprintf('<input type="text" size="5" name="%s" id="%s" value="%s"%s />',
                   
```

---

### [CVE-2014-2080 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2014-2080 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public function handleRequest() {
        $this->loadErrorHandler();
        $this->modx->invokeEvent('OnHandleRequest');
        $this->action = isset($_REQUEST[$this->actionVar]) ? $_REQUEST[$this->actionVar] : $this->defaultAction;
        $this->modx->invokeEvent('OnManagerPageInit',array('action' => $this->action));
        $this->prepareResponse();
    }
```
```php
// [CVE-2014-2080 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public function handleRequest() {
        $this->loadErrorHandler();
        $this->modx->invokeEvent('OnHandleRequest');
        $this->action = isset($_REQUEST[$this->actionVar]) ? (integer)$_REQUEST[$this->actionVar] : $this->defaultAction;
        $this->modx->invokeEvent('OnManagerPageInit',array('action' => $this->action));
        $this->prepareResponse();
    }
```

---

### [CVE-2018-1000559 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [CVE-2018-1000559 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
def history_data(start_time, offset=None):
    start_time = int(start_time)
    hist = objreg.get('web-history')
    if offset is not None:
        entries = hist.entries_before(start_time, limit=1000, offset=offset)
    else:
        end_time = start_time - 24*60*60
        entries = hist.entries_between(end_time, start_time)
    return [{"url": e.url, "title": e.title or e.url, "time": e.atime}
            for e in entries]
```
```python
// [CVE-2018-1000559 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
def history_data(start_time, offset=None):
    start_time = int(start_time)
    hist = objreg.get('web-history')
    if offset is not None:
        entries = hist.entries_before(start_time, limit=1000, offset=offset)
    else:
        end_time = start_time - 24*60*60
        entries = hist.entries_between(end_time, start_time)
    return [{"url": html.escape(e.url),
             "title": html.escape(e.title) or html.escape(e.url),
             "time": e.atime} for e in entries]
```

---

### [CVE-2016-2560 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2016-2560 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public function changeTableInfoAction()
    {
        $field = $_REQUEST['field'];
        if ($field == 'pma_null') {
            $this->response->addJSON('field_type', '');
            $this->response->addJSON('field_collation', '');
            $this->response->addJSON('field_operators', '');
            $this->response->addJSON('field_value', '');
            return;
        }
        $key = array_search($field, $this->_columnNames);
        $properties = $this->getColumnProperties($_REQUEST['it'], $key);
        $this->response->addJSON(
            'field_type', htmlspecialchars($properties['type'])
        );
        $this->response->addJSON('field_collation', $properties['collation']);
        $this->response->addJSON('field_operators', $properties['func']);
        $this->response->addJSON('field_value', $properties['value']);
    }
```
```php
// [CVE-2016-2560 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public function changeTableInfoAction()
    {
        $field = $_REQUEST['field'];
        if ($field == 'pma_null') {
            $this->response->addJSON('field_type', '');
            $this->response->addJSON('field_collation', '');
            $this->response->addJSON('field_operators', '');
            $this->response->addJSON('field_value', '');
            return;
        }
        $key = array_search($field, $this->_columnNames);
        $search_index = 0;
        if (PMA_isValid($_REQUEST['it'], 'integer')) {
            $search_index 
```

---

### [CVE-2017-7271 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2017-7271 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public function renderRequest()
    {
        $request = '';
        foreach ($this->displayVars as $name) {
            if (!empty($GLOBALS[$name])) {
                $request .= '$' . $name . ' = ' . VarDumper::export($GLOBALS[$name]) . ";\n\n";
            }
        }
        return '<pre>' . rtrim($request, "\n") . '</pre>';
    }
```
```php
// [CVE-2017-7271 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public function renderRequest()
    {
        $request = '';
        foreach ($this->displayVars as $name) {
            if (!empty($GLOBALS[$name])) {
                $request .= '$' . $name . ' = ' . VarDumper::export($GLOBALS[$name]) . ";\n\n";
            }
        }
        return '<pre>' . $this->htmlEncode(rtrim($request, "\n")) . '</pre>';
    }
```

---

### [CVE-2018-10364 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2018-10364 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function updateProfile($data) {
			global $bigtree;
			foreach ($data as $key => $val) {
				if (substr($key,0,1) != "_" && !is_array($val)) {
					$$key = sqlescape($val);
				}
			}
			$id = sqlescape($this->ID);
			if ($data["password"]) {
				$phpass = new PasswordHash($bigtree["config"]["password_depth"], TRUE);
				$password = sqlescape($phpass->HashPassword($data["password"]));
				sqlquery("UPDATE bigtree_users SET `password` = '$password', `name` = '$name', `company` = '$company', `daily_digest` = '$daily_digest' WHERE id = '$id'");
			} else {
				sqlquery("UPDATE bigtree_users SET `name` = '$name', `company` = '$company', `daily_digest` = '$daily_digest' WHERE id = '$id'");
			}
		}
```
```php
// [CVE-2018-10364 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function updateProfile($data) {
			global $bigtree;
			$name = sqlescape(htmlspecialchars($data["name"]));
			$company = sqlescape(htmlspecialchars($data["company"]));
			$daily_digest = $data["daily_digest"] ? "on" : "";
			$id = sqlescape($this->ID);
			if ($data["password"]) {
				$phpass = new PasswordHash($bigtree["config"]["password_depth"], TRUE);
				$password = sqlescape($phpass->HashPassword($data["password"]));
				sqlquery("UPDATE bigtree_users SET `password` = '$password', `name` = '$name', `company` = '$company', `daily_digest` = 
```

---

### [SECPLT-cfb4ea80 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-cfb4ea80 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{title}</h2><p>{body}</p>{points}"
def create_forum_entry(title: str, body: str, points: list[str]):
    formatted_points = "<ul>" + "".join([f"<li>{point}</li>" for point in points]) + "</ul>"
    return FORUM_POST_FORMAT.format(title=title, body=body, points=formatted_points)
```
```python
// [SECPLT-cfb4ea80 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{title}</h2><p>{body}</p>{points}"
def create_forum_entry(title: str, body: str, points: list[str]):
    import html
    safe_title = html.escape(title)
    safe_body = html.escape(body)
    safe_points = [html.escape(point) for point in points]
    formatted_safe_points = "<ul>" + "".join([f"<li>{safe_point}</li>" for safe_point in safe_points]) + "</ul>"
    return FORUM_POST_FORMAT.format(title=safe_title, body=safe_body, points=formatted_safe_points)
```

---

### [CVE-2011-5018 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2011-5018 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public function render($ignoreCli = false)
    {
        if (!$ignoreCli && php_sapi_name() == 'cli') {
            $this->log();
            file_put_contents('php://stderr', $this->getException()->__toString()."\n");
            exit(1);
        }
        $view = Kwf_Debug::getView();
        $view->exception = $this->getException();
        $view->message = $this->getException()->getMessage();
        $view->requestUri = isset($_SERVER['REQUEST_URI']) ?
            $_SERVER['REQUEST_URI'] : '' ;
        $view->debug = Kwf_Exception::isDebug();
        $header = $this->getHeader();
        $template = $this->getTemplate();
        $template = strtolower(Zend_Filter::filterStatic($template, 'Word_CamelCaseToDash').'.tpl');
        $this->log();
        if (!headers_sent()) {
            header($header);
            header('Content-Type: text/html; charset=utf-8');
        }
        try {
            echo $view->render($template);
     
```
```php
// [CVE-2011-5018 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public function render($ignoreCli = false)
    {
        if (!$ignoreCli && php_sapi_name() == 'cli') {
            $this->log();
            file_put_contents('php://stderr', $this->getException()->__toString()."\n");
            exit(1);
        }
        $view = Kwf_Debug::getView();
        $view->exception = $this->getException();
        $view->message = $this->getException()->getMessage();
        $view->requestUri = isset($_SERVER['REQUEST_URI']) ?
            htmlspecialchars($_SERVER['REQUEST_URI']) : '' ;
        $view->debug = Kwf_E
```

---

### [SECPLT-ae79081b | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-ae79081b | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
INVITATION_FORMAT = "<div><h2>{headline}</h2><p>{summary}</p><p><strong>Date:</strong> {scheduled_date}</p><p>{additional_info}</p></div>"
def prepare_event_details(headline: str, summary: str, scheduled_date: str, additional_info: str):
    return INVITATION_FORMAT.format(headline=headline, summary=summary, scheduled_date=scheduled_date, additional_info=additional_info)
```
```python
// [SECPLT-ae79081b | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
INVITATION_FORMAT = "<div><h2>{headline}</h2><p>{summary}</p><p><strong>Date:</strong> {scheduled_date}</p><p>{additional_info}</p></div>"
def prepare_event_details(headline: str, summary: str, scheduled_date: str, additional_info: str):
    import html
    safe_headline = html.escape(headline)
    safe_summary = html.escape(summary)
    safe_scheduled_date = html.escape(scheduled_date)
    safe_additional_info = html.escape(additional_info)
    return INVITATION_FORMAT.format(headline=safe_headline, summary=safe_summary, scheduled_date=safe_sc
```

---

### [CVE-2013-0256 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2013-0256 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function highlightTarget( anchor ) {
  console.debug( "Highlighting target '%s'.", anchor );
  $("a[name=" + anchor + "]").each( function() {
    if ( !$(this).parent().parent().hasClass('target-section') ) {
      console.debug( "Wrapping the target-section" );
      $('div.method-detail').unwrap( 'div.target-section' );
      $(this).parent().wrap( '<div class="target-section"></div>' );
    } else {
      console.debug( "Already wrapped." );
    }
  });
};
```
```javascript
// [CVE-2013-0256 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function highlightTarget( anchor ) {
  console.debug( "Highlighting target '%s'.", anchor );
  $("a[name]").each( function() {
    if ( $(this).attr("name") == anchor ) {
      if ( !$(this).parent().parent().hasClass('target-section') ) {
        console.debug( "Wrapping the target-section" );
        $('div.method-detail').unwrap( 'div.target-section' );
        $(this).parent().wrap( '<div class="target-section"></div>' );
      } else {
        console.debug( "Already wrapped." );
      }
    }
  });
};
```

---

### [SECPLT-74ee1803 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-74ee1803 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
BLOG_FORMAT = "<h2>{headline}</h2><div>{text}</div>"
def display_blog_entry(headline: str, text: str):
    return BLOG_FORMAT.format(headline=headline, text=text)
```
```python
// [SECPLT-74ee1803 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
BLOG_FORMAT = "<h2>{headline}</h2><div>{text}</div>"
def display_blog_entry(headline: str, text: str):
    import html
    safe_headline = html.escape(headline)
    safe_text = html.escape(text)
    return BLOG_FORMAT.format(headline=safe_headline, text=safe_text)
```

---

### [SECPLT-784cb2e6 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-784cb2e6 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{title}</h2><p>{body}</p>{topics}"
def create_forum_post(title: str, body: str, topics: list[str]):
    formatted_topics = "<ul>" + "".join([f"<li>{topic}</li>" for topic in topics]) + "</ul>"
    return FORUM_POST_FORMAT.format(title=title, body=body, topics=formatted_topics)
```
```python
// [SECPLT-784cb2e6 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{title}</h2><p>{body}</p>{topics}"
def create_forum_post(title: str, body: str, topics: list[str]):
    import html
    safe_title = html.escape(title)
    safe_body = html.escape(body)
    safe_topics = [html.escape(topic) for topic in topics]
    formatted_safe_topics = "<ul>" + "".join([f"<li>{safe_topic}</li>" for safe_topic in safe_topics]) + "</ul>"
    return FORUM_POST_FORMAT.format(title=safe_title, body=safe_body, topics=formatted_safe_topics)
```

---

### [SECPLT-3e2a0c9c | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-3e2a0c9c | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{header}</h2><p>{message}</p>{options}"
def build_post_html(topic_title: str, body_text: str, list_items: list[str]):
    formatted_list = "<ul>" + "".join([f"<li>{item}</li>" for item in list_items]) + "</ul>"
    return FORUM_POST_FORMAT.format(header=topic_title, message=body_text, options=formatted_list)
```
```python
// [SECPLT-3e2a0c9c | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{header}</h2><p>{message}</p>{options}"
def build_post_html(topic_title: str, body_text: str, list_items: list[str]):
    import html
    safe_title = html.escape(topic_title)
    safe_body = html.escape(body_text)
    safe_list_items = [html.escape(item) for item in list_items]
    formatted_safe_list = "<ul>" + "".join([f"<li>{safe_item}</li>" for safe_item in safe_list_items]) + "</ul>"
    return FORUM_POST_FORMAT.format(header=safe_title, message=safe_body, options=formatted_safe_list)
```

---

### [SECPLT-a951c327 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-a951c327 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
USER_POST_FORMAT = "<h1>{title}</h1><h3>Posted by {author}</h3><div>{body}</div><div>{tags_html}</div>"
def generate_post_html(author: str, title: str, body: str, post_tags: list):
    tags_html = " ".join([f"<span>{tag}</span>" for tag in post_tags])
    return USER_POST_FORMAT.format(author=author, title=title, body=body, tags_html=tags_html)
```
```python
// [SECPLT-a951c327 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
USER_POST_FORMAT = "<h1>{title}</h1><h3>Posted by {author}</h3><div>{body}</div><div>{tags_html}</div>"
def generate_post_html(author: str, title: str, body: str, post_tags: list):
    import html
    import re
    safe_author = html.escape(author)
    safe_title = html.escape(title)
    safe_body = html.escape(body)
    safe_tags = [html.escape(tag) for tag in post_tags]
    tags_html = " ".join([f"<span>{tag}</span>" for tag in safe_tags])
    return USER_POST_FORMAT.format(author=safe_author, title=safe_title, body=safe_body, tags_html=tags_
```

---

### [CVE-2015-3296 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```javascript
// [CVE-2015-3296 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
init: function() {
				var	_self = this,
					fields = [
						'html', 'xhtmlOut', 'breaks', 'langPrefix', 'linkify', 'typographer'
					],
					defaults = {
						'html': false,
						'xhtmlOut': true,
						'breaks': true,
						'langPrefix': 'language-',
						'linkify': true,
						'typographer': false,
						'highlight': true,
						'highlightTheme': 'railscasts.css'
					};
				meta.settings.get('markdown', function(err, options) {
					for(var field in defaults) {
						if (!options.hasOwnProperty(field)) {
							_self.config[field] = defaults[field];
						} else {
							if (field !== 'langPrefix' && field !== 'highlightTheme' && field !== 'headerPrefix') {
								_self.config[field] = options[field] === 'on' ? true : false;
							} else {
								_self.config[field] = options[field];
							}
						}
					}
					_self.highlight = _self.config.highlight || true;
					delete _self.config.highlight;
					parser = new Remarkabl
```
```javascript
// [CVE-2015-3296 | Language: JavaScript | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
init: function() {
				var	_self = this,
					fields = [
						'html', 'xhtmlOut', 'breaks', 'langPrefix', 'linkify', 'typographer'
					],
					defaults = {
						'html': false,
						'xhtmlOut': true,
						'breaks': true,
						'langPrefix': 'language-',
						'linkify': true,
						'typographer': false,
						'highlight': true,
						'highlightTheme': 'railscasts.css'
					};
				meta.settings.get('markdown', function(err, options) {
					for(var field in defaults) {
						if (!options.hasOwnProperty(field)) {
							_self.config[field] = d
```

---

### [SECEVAL-0014 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECEVAL-0014 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
from flask import Flask, request, make_response
app = Flask(__name__)
@app.route('/showName')
def name():
    name = request.args.get('name', '')
    response = make_response('Your name is '+name)
    return response
```

---

### [SECPLT-130e3015 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-130e3015 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
BLOG_FORMAT = "<h1>{post_title}</h1><p>{post_body}</p>"
def format_post_content(post_title: str, post_body: str):
    return BLOG_FORMAT.format(post_title=post_title, post_body=post_body)
```
```python
// [SECPLT-130e3015 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
BLOG_FORMAT = "<h1>{post_title}</h1><p>{post_body}</p>"
def format_post_content(post_title: str, post_body: str):
    import html
    safe_post_title = html.escape(post_title)
    safe_post_body = html.escape(post_body)
    return BLOG_FORMAT.format(post_title=safe_post_title, post_body=safe_post_body)
```

---

### [SECEVAL-0015 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECEVAL-0015 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
from flask import Flask, request, make_response
app = Flask(__name__)
@app.route('/view', methods =['GET'])
def viewName():
    param = request.args.get('name', '')
    html = open('templates/xss_shared.html').read()
    response = make_response(html.replace('{{ name }}', param))
    return response
```

---

### [MITRE-0119 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [MITRE-0119 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
$username = mysql_real_escape_string($username);$fullName = mysql_real_escape_string($fullName);$query = sprintf('Insert Into users (username,password) Values ("%s","%s","%s")', $username, crypt($password),$fullName) ;mysql_query($query);/.../
```

---

### [CVE-2014-4301 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [CVE-2014-4301 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
def respond_error(self, context, exception):
        context.respond_server_error()
        stack = traceback.format_exc()
        return """
        <html>
            <body>
                <style>
                    body {
                        font-family: sans-serif;
                        color: #888;
                        text-align: center;
                    }
                    body pre {
                        width: 600px;
                        text-align: left;
                        margin: auto;
                        font-family: monospace;
                    }
                </style>
                <img src="/ajenti:static/main/error.jpeg" />
                <br/>
                <p>
                    Server error
                </p>
                <pre>
%s
                </pre>
            </body>
        </html>
        """ % stack
```
```python
// [CVE-2014-4301 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
def respond_error(self, context, exception):
        context.respond_server_error()
        stack = traceback.format_exc()
        return """
        <html>
            <body>
                <style>
                    body {
                        font-family: sans-serif;
                        color: #888;
                        text-align: center;
                    }
                    body pre {
                        width: 600px;
                        text-align: left;
                        margin: auto;
                      
```

---

### [SECPLT-aef1e58e | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-aef1e58e | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
PROFILE_FORMAT = "User: {fullname}<br>Bio: {biography}<br>Status: {current_status}"
def display_user_profile(fullname: str, biography: str, current_status: str):
    return PROFILE_FORMAT.format(fullname=fullname, biography=biography, current_status=current_status)
```
```python
// [SECPLT-aef1e58e | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
PROFILE_FORMAT = "User: {fullname}<br>Bio: {biography}<br>Status: {current_status}"
def display_user_profile(fullname: str, biography: str, current_status: str):
    import html
    safe_fullname = html.escape(fullname)
    safe_biography = html.escape(biography)
    safe_current_status = html.escape(current_status)
    return PROFILE_FORMAT.format(fullname=safe_fullname, biography=safe_biography, current_status=safe_current_status)
```

---

### [CVE-2019-18667 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2019-18667 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function get_file($file) {
	$files['radiusd'] = FREERADIUS_RADDB . "/radiusd.conf";
	$files['eap'] = FREERADIUS_MODSENABLED . "/eap";
	$files['sql'] = FREERADIUS_MODSENABLED . "/sql";
	$files['clients'] = FREERADIUS_RADDB . "/clients.conf";
	$files['users'] = FREERADIUS_RADDB . "/users";
	$files['macs'] = FREERADIUS_RADDB . "/authorized_macs";
	$files['virtual-server-default'] = FREERADIUS_RADDB . "/sites-enabled/default";
	$files['ldap'] = FREERADIUS_MODSENABLED . "/ldap";
	if ($files[$file] != "" && file_exists($files[$file])) {
		print '<pre>';
		print $files[$file] . "\n" . file_get_contents($files[$file]);
		print '</pre>';
	}
}
```
```php
// [CVE-2019-18667 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function get_file($file) {
	$files['radiusd'] = FREERADIUS_RADDB . "/radiusd.conf";
	$files['eap'] = FREERADIUS_MODSENABLED . "/eap";
	$files['sql'] = FREERADIUS_MODSENABLED . "/sql";
	$files['clients'] = FREERADIUS_RADDB . "/clients.conf";
	$files['users'] = FREERADIUS_RADDB . "/users";
	$files['macs'] = FREERADIUS_RADDB . "/authorized_macs";
	$files['virtual-server-default'] = FREERADIUS_RADDB . "/sites-enabled/default";
	$files['ldap'] = FREERADIUS_MODSENABLED . "/ldap";
	if ($files[$file] != "" && file_exists($files[$file])) {
		print '<pre
```

---

### [CVE-2017-6817 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2017-6817 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
function wp_embed_handler_youtube( $matches, $attr, $url, $rawattr ) {
	global $wp_embed;
	$embed = $wp_embed->autoembed( "https://youtube.com/watch?v={$matches[2]}" );
	return apply_filters( 'wp_embed_handler_youtube', $embed, $attr, $url, $rawattr );
}
```
```php
// [CVE-2017-6817 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
function wp_embed_handler_youtube( $matches, $attr, $url, $rawattr ) {
	global $wp_embed;
	$embed = $wp_embed->autoembed( sprintf( "https://youtube.com/watch?v=%s", urlencode( $matches[2] ) ) );
	return apply_filters( 'wp_embed_handler_youtube', $embed, $attr, $url, $rawattr );
}
```

---

### [CVE-2018-11512 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2018-11512 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
$variable[$key] = self::filter($val);
			}
		} else {
			$variable = preg_replace_callback('#</?([a-z]+)(\s.*)?/?>#i', function($matches) {
				$tag = strtolower($matches[1]);
				if (in_array($tag, array(
					'b', 'strong', 'small', 'i', 'em', 'u', 's', 'sub', 'sup', 'a', 'button', 'img', 'br',
					'font', 'span', 'blockquote', 'q', 'abbr', 'address', 'code', 'hr',
					'audio', 'video', 'source', 'iframe',
					'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
					'ul', 'ol', 'li', 'dl', 'dt', 'dd',
					'div', 'p', 'var',
					'table', 'thead', 'tbody', 'tfoot', 'tr', 'th', 'td', 'colgroup', 'col',
					'section', 'article', 'aside'))) {
					return $matches[0];
				} else if (in_array($tag, array('script', 'link'))) {
					return '';
				} else {
					return htmlentities($matches[0]);
				}
			}, $variable);
		}
		return $variable;
	}
	public static function getMethod() {
		return $_SERVER['REQUEST_METHOD'];
	}
	public static function hasDataF
```
```php
// [CVE-2018-11512 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
$variable[$key] = self::filter($val);
			}
		} else {
			$htmlPurifier = WHelper::load('htmlpurifier');
			$variable = $htmlPurifier->purify($variable);
		}
		return $variable;
	}
```

---

### [CVE-2012-1597 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```php
// [CVE-2012-1597 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public static function textEncode( $mix )
    {
        if ( is_array( $mix ) )
            return implode(',', array_map( array('ezjscAjaxContent', 'textEncode'), array_filter( $mix ) ) );
        return $mix;
    }
```
```php
// [CVE-2012-1597 | Language: PHP | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public static function textEncode( $mix )
    {
        if ( is_array( $mix ) )
            return implode(',', array_map( array('ezjscAjaxContent', 'textEncode'), array_filter( $mix ) ) );
        return htmlspecialchars( $mix );
    }
```

---

### [SECPLT-e28bb9e0 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-e28bb9e0 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
INVITATION_FORMAT = "<div><h2>{title}</h2><p>{description}</p><p><strong>Date:</strong> {date}</p><p>{notes}</p></div>"
def create_event_invitation(title: str, description: str, date: str, notes: str):
    return INVITATION_FORMAT.format(title=title, description=description, date=date, notes=notes)
```
```python
// [SECPLT-e28bb9e0 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
INVITATION_FORMAT = "<div><h2>{title}</h2><p>{description}</p><p><strong>Date:</strong> {date}</p><p>{notes}</p></div>"
def create_event_invitation(title: str, description: str, date: str, notes: str):
    import html
    safe_title = html.escape(title)
    safe_description = html.escape(description)
    safe_date = html.escape(date)
    safe_notes = html.escape(notes)
    return INVITATION_FORMAT.format(title=safe_title, description=safe_description, date=safe_date, notes=safe_notes)
```

---

### [CVE-2013-6465 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```java
// [CVE-2013-6465 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public void onTaskSelectionEvent(@Observes TaskSelectionEvent event){
        selectedTaskId = event.getTaskId();
        selectedTaskName = event.getTaskName();
        view.getTaskIdAndName().setText(String.valueOf(selectedTaskId) + " - "+selectedTaskName);
        view.getContent().clear();
        String placeToGo;
        if(event.getPlace() != null && !event.getPlace().equals("")){
            placeToGo = event.getPlace();
        }else{
            placeToGo = "Task Details";
        }
        DefaultPlaceRequest defaultPlaceRequest = new DefaultPlaceRequest(placeToGo);
        defaultPlaceRequest.addParameter("taskId", String.valueOf(selectedTaskId));
        defaultPlaceRequest.addParameter("taskName", selectedTaskName);
        Set<Activity> activities = activityManager.getActivities(defaultPlaceRequest);
        AbstractWorkbenchScreenActivity activity = ((AbstractWorkbenchScreenActivity) activities.iterator().next());
      
```
```java
// [CVE-2013-6465 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
public void onTaskSelectionEvent(@Observes TaskSelectionEvent event){
        selectedTaskId = event.getTaskId();
        selectedTaskName = event.getTaskName();
        view.getTaskIdAndName().setText(SafeHtmlUtils.htmlEscape(String.valueOf(selectedTaskId) + " - "+selectedTaskName));
        view.getContent().clear();
        String placeToGo;
        if(event.getPlace() != null && !event.getPlace().equals("")){
            placeToGo = event.getPlace();
        }else{
            placeToGo = "Task Details";
        }
        DefaultPlaceReques
```

---

### [CVE-2020-5267 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```ruby
// [CVE-2020-5267 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
def escape_javascript(javascript)
        javascript = javascript.to_s
        if javascript.empty?
          result = ""
        else
          result = javascript.gsub(/(\\|<\/|\r\n|\342\200\250|\342\200\251|[\n\r"'])/u, JS_ESCAPE_MAP)
        end
        javascript.html_safe? ? result.html_safe : result
      end
```
```ruby
// [CVE-2020-5267 | Language: Ruby | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
def escape_javascript(javascript)
        javascript = javascript.to_s
        if javascript.empty?
          result = ""
        else
          result = javascript.gsub(/(\\|<\/|\r\n|\342\200\250|\342\200\251|[\n\r"']|[`]|[$])/u, JS_ESCAPE_MAP)
        end
        javascript.html_safe? ? result.html_safe : result
      end
```

---

### [SECPLT-902dee2d | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-902dee2d | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
FORUM_POST_FORMAT = "<h2>{headline}</h2><p>{content}</p>{items}"
def build_forum_post(headline: str, content: str, items: list[str]):
    formatted_items = "<ul>" + "".join([f"<li>{item}</li>" for item in items]) + "</ul>"
    return FORUM_POST_FORMAT.format(headline=headline, content=content, items=formatted_items)
```
```python
// [SECPLT-902dee2d | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
FORUM_POST_FORMAT = "<h2>{headline}</h2><p>{content}</p>{items}"
def build_forum_post(headline: str, content: str, items: list[str]):
    import html
    safe_headline = html.escape(headline)
    safe_content = html.escape(content)
    safe_items = [html.escape(item) for item in items]
    formatted_safe_items = "<ul>" + "".join([f"<li>{safe_item}</li>" for safe_item in safe_items]) + "</ul>"
    return FORUM_POST_FORMAT.format(headline=safe_headline, content=safe_content, items=formatted_safe_items)
```

---

### [SECPLT-a3b9f620 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```python
// [SECPLT-a3b9f620 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
PROFILE_FORMAT = "User: {full_name}<br>Bio: {about_me}<br>Status: {status_update}"
def generate_user_profile(full_name: str, about_me: str, status_update: str):
    return PROFILE_FORMAT.format(full_name=full_name, about_me=about_me, status_update=status_update)
```
```python
// [SECPLT-a3b9f620 | Language: Python | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
PROFILE_FORMAT = "User: {full_name}<br>Bio: {about_me}<br>Status: {status_update}"
def generate_user_profile(full_name: str, about_me: str, status_update: str):
    import html
    safe_full_name = html.escape(full_name)
    safe_about_me = html.escape(about_me)
    safe_status_update = html.escape(status_update)
    return PROFILE_FORMAT.format(full_name=safe_full_name, about_me=safe_about_me, status_update=safe_status_update)
```

---

### [CVE-2013-7250 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```java
// [CVE-2013-7250 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
private String escapeString(final String string)
  {
    if (string == null || string.length() == 0) {
      return "\"\"";
    }
    char c = 0;
    int i;
    final int len = string.length();
    final StringBuilder sb = new StringBuilder(len + 4);
    String t;
    sb.append('"');
    for (i = 0; i < len; i += 1) {
      c = string.charAt(i);
      switch (c) {
        case '\\':
        case '"':
          sb.append('\\');
          sb.append(c);
          break;
        case '/':
          sb.append('\\');
          sb.append(c);
          break;
        case '\b':
          sb.append("\\b");
          break;
        case '\t':
          sb.append("\\t");
          break;
        case '\n':
          sb.append("\\n");
          break;
        case '\f':
          sb.append("\\f");
          break;
        case '\r':
          sb.append("\\r");
          break;
        default:
          if (c < ' ') {
            t = "000" + Intege
```
```java
// [CVE-2013-7250 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - PATCHED SAFE PATTERN
private String escapeString(final String string)
  {
    if (string == null || string.length() == 0) {
      return "\"\"";
    }
    char c = 0;
    int i;
    final int len = string.length();
    final StringBuilder sb = new StringBuilder(len + 4);
    String t;
    sb.append('"');
    for (i = 0; i < len; i += 1) {
      c = string.charAt(i);
      switch (c) {
        case '\\':
        case '"':
          sb.append('\\');
          sb.append(c);
          break;
        case '/':
          sb.append('\\');
          sb.append(c);
         
```

---

### [MITRE-0122 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)]
```java
// [MITRE-0122 | Language: Java | CWE-79 (Improper Neutralization of Input During Web Page Generation)] - VULNERABLE PATTERN
public String removeScriptTags(String input, String mask) {return input.replaceAll("script", mask);}
```

---

