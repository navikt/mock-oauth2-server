<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
    <title>callback</title>
<body onload="document.callback.submit()">
<form action="${redirect_uri}" name="callback" autocomplete="off" method="post">
    <input type="hidden" name="code" value="${code}"/>
    <#if state??>
    <input type="hidden" name="state" value="${state}"/>
    </#if>
    <#if iss??>
    <input type="hidden" name="iss" value="${iss}"/>
    </#if>
</form>
</body>
</html>
