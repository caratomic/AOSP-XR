/* .965-only boot-mode admission: no compositor restart, no flash, no IR writes. */
#define _POSIX_C_SOURCE 200809L
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/system_properties.h>
#include <time.h>
#include "../foundation-965-b2-disp/initramfs/b2_disp.h"
static int64_t now_ms(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;}
static int sym(void *h,const char *n,void *out,size_t s){void*p=dlsym(h,n);if(!p||s!=sizeof(p))return -1;memcpy(out,&p,s);return 0;}
static int worker(int confirm){
 void*h=dlopen("/vendor/lib64/libdisplayconfig.qti.so",RTLD_NOW|RTLD_LOCAL);if(!h)return 10;
 int(*create)(const void*,void*,void**)=0;void(*destroy)(void*)=0;
 int(*count)(void*,int,uint32_t*)=0;int(*active)(void*,int,uint32_t*)=0;
 int(*attr)(void*,uint32_t,int,void*)=0;int(*set)(void*,int,uint32_t)=0;
#define S(v,n) if(sym(h,n,&v,sizeof(v)))return 11
 S(create,"_ZN13DisplayConfig15ClientInterface6CreateENSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEPNS_14ConfigCallbackEPPS0_");
 S(destroy,"_ZN13DisplayConfig15ClientInterface7DestroyEPS0_");
 S(count,"_ZN13DisplayConfig10ClientImpl14GetConfigCountENS_11DisplayTypeEPj");
 S(active,"_ZN13DisplayConfig10ClientImpl15GetActiveConfigENS_11DisplayTypeEPj");
 S(attr,"_ZN13DisplayConfig10ClientImpl20GetDisplayAttributesEjNS_11DisplayTypeEPNS_10AttributesE");
 S(set,"_ZN13DisplayConfig10ClientImpl15SetActiveConfigENS_11DisplayTypeEj");
 /* Exact vendor libc++ empty string indirect ABI, validated by the read-only probe. */
 uint64_t empty[3]={0};void*c=0;if(create(empty,0,&c)||!c)return 12;
 uint32_t n=0,a=~0u,target=~0u;int rc=13;
 if(count(c,1,&n)||!n||n>16||active(c,1,&a))goto done;
 for(uint32_t i=0;i<n;i++){
  struct{uint64_t before;uint32_t w[64];uint64_t after;} out;
  memset(&out,0,sizeof(out));out.before=out.after=UINT64_C(0x5a12345678abcdef);
  if(attr(c,i,1,out.w)||out.before!=UINT64_C(0x5a12345678abcdef)||out.after!=UINT64_C(0x5a12345678abcdef))goto done;
  if(out.w[0]>=11110000&&out.w[0]<=11112000&&out.w[1]==3840&&out.w[2]==1920){if(target!=~0u)goto done;target=i;}
 }
 if(target==~0u)goto done;
 if(a!=target&&set(c,1,target))goto done;
 if(active(c,1,&a)||a!=target)goto done;
 if(confirm){int verified=0;for(int i=0;i<100;i++){FILE*f=fopen("/sys/class/drm/dsi-display-primary/panel_fps","r");int fps=0;if(f){if(fscanf(f,"%d",&fps)==1&&fps==90)verified=1;fclose(f);}if(verified)break;struct timespec t={0,10000000};nanosleep(&t,0);}if(!verified){rc=14;goto done;}}
 printf("AOSP_BOOT_MODE90 count=%u target=%u active=%u verified=1\n",n,target,a);fflush(stdout);rc=0;
 done:destroy(c);return rc;
}
int main(int argc,char **argv){
 int release=argc==2&&!strcmp(argv[1],"--release");
 int confirm=argc==2&&!strcmp(argv[1],"--confirm");
 if(argc>2||(argc==2&&!release&&!confirm))return 26;
 if(!release){char flag[PROP_VALUE_MAX]={0};if(__system_property_get("debug.aosp.boot_display_cold_ready",flag)!=1||strcmp(flag,"1"))return 25;}
 int64_t begin=now_ms();if(begin<0)return 20;
 pid_t p=fork();if(p<0)return 21;if(!p){if(release){struct b2_disp_result out;int rc=b2_disp_run_probe(&out);printf("AOSP_BOOT_COLD_RELEASE rc=%d cleanup=%u\n",rc,out.cleanup_ok);fflush(stdout);_exit(rc);} _exit(worker(confirm));}
 int status=0,ok=0,reaped=0;
 for(;;){pid_t w=waitpid(p,&status,WNOHANG);if(w==p){reaped=1;ok=WIFEXITED(status)&&WEXITSTATUS(status)==0;break;}if(w<0)break;
  int64_t n=now_ms();if(n<0||n-begin>=6000)break;struct timespec t={0,10000000};nanosleep(&t,0);
 }
 if(!ok){if(!reaped)kill(p,SIGKILL);int64_t end=now_ms();for(int i=0;i<10;i++){if(waitpid(p,&status,WNOHANG)==p)break;int64_t n=now_ms();if(end<0||n<0||n-end>=100)break;struct timespec t={0,10000000};nanosleep(&t,0);}fprintf(stderr,"AOSP_BOOT_MODE90 failed_closed\n");return 22;}
 int64_t n=now_ms();if(n<0||n-begin>6000)return 23;
 const char*name=release?"debug.aosp.boot_display_cold_ready":confirm?"debug.aosp.boot_display_confirmed":"debug.aosp.boot_display_ready";
 char flag[PROP_VALUE_MAX]={0};if(__system_property_get(name,flag)==1&&!strcmp(flag,"1"))return 0;
 return __system_property_set(name,"1")?24:0;
}
