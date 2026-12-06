    async function changeUserRole(userId, username){
      if(!isAdmin)return;
      const role=prompt(`Change role for "${username}".\n\nEnter one of: TRANSACTION_USER, SUB_LENDER, ADMIN`,"TRANSACTION_USER");
      if(role===null)return;
      const r=role.trim().toUpperCase();
      if(!['TRANSACTION_USER','SUB_LENDER','ADMIN'].includes(r))return alert("Invalid role. Use TRANSACTION_USER, SUB_LENDER, or ADMIN.");
      try{
        await api(`/api/users/${userId}`,{method:'PATCH',body:JSON.stringify({role:r})});
        users=await api('/api/users');
        renderUsersPage();
        alert(`Role changed to ${r} for "${username}".`);
      }catch(err){alert("Failed: "+err.message);}
    }
