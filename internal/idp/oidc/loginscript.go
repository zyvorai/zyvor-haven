// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package oidc

import "html/template"

// loginScript is the optional enhancement of the hosted sign-in page. It is
// static text (nothing from the request is interpolated; the only wording it
// uses arrives in a data-msg attribute), runs only with the response's nonce
// and touches nothing but the password field, the "Show" button and the
// Caps Lock hint. The page is complete without it: the button is hidden and
// the hint is an empty paragraph until the script runs.
//
//   - Show/hide password: a toggle button (aria-pressed, aria-controls) that
//     flips the field between type=password and type=text. The field is put
//     back to type=password on submit and when the page is restored from the
//     back/forward cache, so a revealed password is never kept around.
//   - Caps Lock hint: a polite live region, filled while the key is on and
//     the password field has focus, emptied on blur.
//
// "Remember the username" is deliberately not offered: it would need
// localStorage or a cookie for a convenience the browser's own autofill and
// the realm's "Keep me signed in" box already provide.
const loginScriptText = `(function(){
var p=document.getElementById('p'),b=document.querySelector('button.reveal'),c=document.getElementById('caps');
if(!p){return;}
function show(on){p.type=on?'text':'password';if(b){b.setAttribute('aria-pressed',on?'true':'false');}}
if(b){b.hidden=false;b.addEventListener('click',function(){show(p.type==='password');});}
if(p.form){p.form.addEventListener('submit',function(){show(false);});}
window.addEventListener('pageshow',function(){show(false);});
if(c){
var m=c.getAttribute('data-msg')||'';
var k=function(e){c.textContent=e.getModifierState&&e.getModifierState('CapsLock')?m:'';};
p.addEventListener('keydown',k);p.addEventListener('keyup',k);
p.addEventListener('blur',function(){c.textContent='';});
}
})();`

var loginScript = template.JS(loginScriptText)
