(function(){
  const cfg=window.RENTCAR_SUPABASE||{};
  if(!cfg.url||!cfg.anonKey||!window.supabase){console.error('Supabase config or SDK missing');return;}
  const client=window.supabase.createClient(cfg.url,cfg.anonKey);
  window.rentcarSupabase=client;
  window.rentcarAuth={
    async signUp({email,password,fullName,phone,role}){
      if(!['owner','renter'].includes(role)) throw new Error('نقش انتخاب‌شده معتبر نیست.');
      const {data,error}=await client.auth.signUp({
        email,password,
        options:{data:{full_name:fullName,phone,role}}
      });
      if(error) throw error;
      return data;
    },
    async signIn({email,password}){
      const {data,error}=await client.auth.signInWithPassword({email,password});
      if(error) throw error;
      return data;
    },
    async signOut(){const {error}=await client.auth.signOut();if(error)throw error;},
    async getProfile(){
      const {data:{user}}=await client.auth.getUser();
      if(!user)return null;
      const {data,error}=await client.from('profiles').select('id,role,full_name,phone,verification_level').eq('id',user.id).single();
      if(error)throw error;
      return {user,profile:data};
    },
    async requireRole(allowed){
      const {data:{session}}=await client.auth.getSession();
      if(!session){location.replace('auth.html');return null;}
      try{
        const result=await this.getProfile();
        if(!result||!allowed.includes(result.profile.role)){
          document.body.innerHTML='<main style="font-family:Tahoma;direction:rtl;padding:32px"><h2>دسترسی مجاز نیست</h2><p>این حساب اجازه ورود به این پنل را ندارد.</p><a href="portal.html">بازگشت</a> · <button onclick="rentcarAuth.signOut().then(()=>location.href=\'auth.html\')">خروج</button></main>';
          return null;
        }
        window.rentcarCurrentUser=result;
        const slot=document.getElementById('rentcarUserLabel');
        if(slot)slot.textContent=result.profile.full_name||result.user.email;
        return result;
      }catch(e){console.error(e);alert('دریافت اطلاعات حساب انجام نشد: '+e.message);return null;}
    }
  };
})();